#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Deutsche Telekom AG
#
# SPDX-License-Identifier: Apache-2.0

# Removes the AuthOperatorRoleBindingsReady condition from all namespaces.
# Run it after disabling the NamespaceStatus controller (--namespacestatus-concurrency=0)
# or rolling back to a release without it, so no stale condition passes a GitOps gate.
# Other namespace conditions are kept. Set DRY_RUN=true to only list affected namespaces.

set -euo pipefail

CONDITION="AuthOperatorRoleBindingsReady"
DRY_RUN="${DRY_RUN:-false}"
failed=0

# One line per namespace: "<name> <type1>,<type2>,...".
listing="$(kubectl get namespaces \
	-o jsonpath='{range .items[*]}{.metadata.name}{" "}{range .status.conditions[*]}{.type}{","}{end}{"\n"}{end}')"

while read -r namespace types; do
	[[ -n "${namespace}" ]] || continue
	IFS=',' read -r -a condition_types <<<"${types:-}"
	for index in "${!condition_types[@]}"; do
		[[ "${condition_types[${index}]}" == "${CONDITION}" ]] || continue
		if [[ "${DRY_RUN}" == "true" ]]; then
			echo "would remove ${CONDITION} from namespace ${namespace}"
			break
		fi
		# The test operation makes the patch fail instead of removing another condition if the list changed.
		if kubectl patch namespace "${namespace}" --subresource=status --type=json -p \
			"[{\"op\":\"test\",\"path\":\"/status/conditions/${index}/type\",\"value\":\"${CONDITION}\"},{\"op\":\"remove\",\"path\":\"/status/conditions/${index}\"}]" >/dev/null; then
			echo "removed ${CONDITION} from namespace ${namespace}"
		else
			echo "failed to remove ${CONDITION} from namespace ${namespace}; re-run the script" >&2
			failed=$((failed + 1))
		fi
		break
	done
done <<<"${listing}"

if ((failed > 0)); then
	echo "${failed} namespace(s) still carry ${CONDITION}" >&2
	exit 1
fi
