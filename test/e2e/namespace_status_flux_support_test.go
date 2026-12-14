//go:build e2e

// SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
// SPDX-License-Identifier: Apache-2.0

package e2e

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	. "github.com/onsi/gomega"

	"github.com/telekom/auth-operator/test/utils"
)

// Flux pins come from versions.env; the defaults keep a plain `go test` run reproducible.
var (
	fluxInstallURL    = getEnvOrDefault("E2E_FLUX_INSTALL_URL", "https://github.com/fluxcd/flux2/releases/download/v2.10.1/install.yaml")
	fluxInstallSHA256 = getEnvOrDefault("E2E_FLUX_INSTALL_SHA256", "4db2fb9ce179622327d3a9a36a765bbfc0329fd50690e8d37da7dd0918b09392")
	registryImage     = getEnvOrDefault("E2E_OCI_REGISTRY_IMAGE", "registry:3.0.0")
)

// Only source-controller and kustomize-controller take part in the gate. notification-controller stays:
// kustomize-controller posts events to it, and each undeliverable event delays the next retry by about 40s.
var unusedFluxControllers = []string{
	"helm-controller", "image-automation-controller", "image-reflector-controller", "source-watcher",
}

// downloadFluxInstall fetches the pinned Flux install manifest and verifies its checksum.
func downloadFluxInstall(dir string) string {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, fluxInstallURL, nil)
	Expect(err).NotTo(HaveOccurred())
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req) // #nosec G107 -- pinned release URL.
	Expect(err).NotTo(HaveOccurred())
	defer resp.Body.Close()
	Expect(resp.StatusCode).To(Equal(http.StatusOK), "download %s", fluxInstallURL)
	data, err := io.ReadAll(resp.Body)
	Expect(err).NotTo(HaveOccurred())
	sum := sha256.Sum256(data)
	Expect(hex.EncodeToString(sum[:])).To(Equal(fluxInstallSHA256), "checksum of %s", fluxInstallURL)
	path := filepath.Join(dir, "flux-install.yaml")
	Expect(os.WriteFile(path, data, 0o600)).To(Succeed())
	return path
}

// installFlux applies the pinned Flux release and waits for the controllers the test uses.
func installFlux(manifest string) {
	output, err := utils.Run(utils.CommandContext(context.Background(), "kubectl", "apply", "--server-side", "-f", manifest))
	Expect(err).NotTo(HaveOccurred(), "%s", output)
	args := append([]string{"delete", "deployment", "-n", "flux-system", "--ignore-not-found"}, unusedFluxControllers...)
	output, err = utils.Run(utils.CommandContext(context.Background(), "kubectl", args...))
	Expect(err).NotTo(HaveOccurred(), "%s", output)
	for _, name := range []string{"source-controller", "kustomize-controller", "notification-controller"} {
		output, err = utils.Run(utils.CommandContext(context.Background(), "kubectl", "rollout", "status",
			"deployment/"+name, "-n", "flux-system", "--timeout=5m"))
		Expect(err).NotTo(HaveOccurred(), "%s", output)
	}
}

// registryManifest runs a plain-HTTP OCI registry for the Flux source; OCIRepository reads it with insecure: true.
func registryManifest(namespace string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Namespace
metadata:
  name: %[1]s
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: registry
  namespace: %[1]s
spec:
  replicas: 1
  selector:
    matchLabels: {app: registry}
  template:
    metadata:
      labels: {app: registry}
    spec:
      containers:
        - name: registry
          image: %[2]s
          ports:
            - containerPort: 5000
          readinessProbe:
            httpGet: {path: /v2/, port: 5000}
---
apiVersion: v1
kind: Service
metadata:
  name: registry
  namespace: %[1]s
spec:
  selector: {app: registry}
  ports:
    - port: 5000
      targetPort: 5000
`, namespace, registryImage)
}

// freeLocalPort returns a port for kubectl port-forward.
func freeLocalPort() int {
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	Expect(err).NotTo(HaveOccurred())
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

// startPortForward forwards localPort to target and returns a stop function.
func startPortForward(namespace, target string, localPort, remotePort int) func() {
	ctx, cancel := context.WithCancel(context.Background())
	cmd := utils.CommandContext(ctx, "kubectl", "port-forward", "-n", namespace, target,
		fmt.Sprintf("%d:%d", localPort, remotePort))
	Expect(cmd.Start()).To(Succeed())
	return func() {
		cancel()
		_ = cmd.Wait()
	}
}

// fluxArtifact packs files into the tar+gzip layer format of `flux push artifact`.
func fluxArtifact(files map[string]string) []byte {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		Expect(tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(files[name])), Typeflag: tar.TypeReg})).To(Succeed())
		_, err := tw.Write([]byte(files[name]))
		Expect(err).NotTo(HaveOccurred())
	}
	Expect(tw.Close()).To(Succeed())
	Expect(gz.Close()).To(Succeed())
	return buf.Bytes()
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int    `json:"size"`
}

// pushOCIArtifact uploads one layer as a Flux artifact with the OCI distribution API.
func pushOCIArtifact(registry, repository, tag string, layer []byte) error {
	client := &http.Client{Timeout: 30 * time.Second}
	base := "http://" + registry + "/v2/" + repository
	upload := func(blob []byte, mediaType string) (ociDescriptor, error) {
		sum := sha256.Sum256(blob)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, base+"/blobs/uploads/", nil)
		if err != nil {
			return ociDescriptor{}, err
		}
		resp, err := client.Do(req) // #nosec G107 -- port-forwarded test registry.
		if err != nil {
			return ociDescriptor{}, err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			return ociDescriptor{}, fmt.Errorf("start upload: HTTP %d", resp.StatusCode)
		}
		location, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
		if err != nil {
			return ociDescriptor{}, err
		}
		query := location.Query()
		query.Set("digest", digest)
		location.RawQuery = query.Encode()
		if err := put(client, location.String(), "application/octet-stream", blob); err != nil {
			return ociDescriptor{}, fmt.Errorf("upload blob: %w", err)
		}
		return ociDescriptor{MediaType: mediaType, Digest: digest, Size: len(blob)}, nil
	}
	config, err := upload([]byte("{}"), "application/vnd.cncf.flux.config.v1+json")
	if err != nil {
		return err
	}
	content, err := upload(layer, "application/vnd.cncf.flux.content.v1.tar+gzip")
	if err != nil {
		return err
	}
	manifest, err := json.Marshal(struct {
		SchemaVersion int             `json:"schemaVersion"`
		MediaType     string          `json:"mediaType"`
		Config        ociDescriptor   `json:"config"`
		Layers        []ociDescriptor `json:"layers"`
	}{2, "application/vnd.oci.image.manifest.v1+json", config, []ociDescriptor{content}})
	if err != nil {
		return err
	}
	return put(client, base+"/manifests/"+url.PathEscape(tag), "application/vnd.oci.image.manifest.v1+json", manifest)
}

func put(client *http.Client, target, contentType string, body []byte) error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("PUT %s: HTTP %d: %s", target, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}
