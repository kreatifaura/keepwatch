#!/bin/sh
set -eu

if [ "$(uname -s)" != "Linux" ] || [ "$(id -u)" != "0" ]; then
    echo "Linux integration requires root on disposable Linux." >&2
    exit 2
fi

if [ "${KEEPWATCH_LINUX_INTEGRATION:-}" != "1" ]; then
    echo "Set KEEPWATCH_LINUX_INTEGRATION=1 explicitly." >&2
    exit 2
fi

if [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ] && \
   [ "${KEEPWATCH_DISPOSABLE_HOST:-}" != "1" ]; then
    echo "Refusing non-container host without disposable-host acknowledgement." >&2
    exit 2
fi

repository=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)

exec /usr/bin/python3 -I -B -c '
import sys
import unittest

sys.path.insert(0, sys.argv[1])
suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[2:])
result = unittest.TextTestRunner(verbosity=2).run(suite)
raise SystemExit(not result.wasSuccessful())
' "$repository" \
    tests.linux.test_manager_linux_integration \
    tests.linux.test_manager_deployment_rehearsal \
    tests.linux.test_threat_intelligence_linux \
    tests.linux.test_threat_proposals_linux \
    tests.linux.test_authentik_rotate_linux \
    tests.linux.test_portal_units_linux \
    tests.linux.test_alert_graph_linux \
    tests.linux.test_signed_approval_linux \
    tests.linux.test_bootstrap_package_linux \
    tests.linux.test_bootstrap_stable_launcher_linux \
    tests.linux.test_bootstrap_legacy_linux \
    tests.linux.test_bootstrap_upgrade_plan_linux \
    tests.linux.test_bootstrap_apply_linux \
    tests.linux.test_bootstrap_upgrade_apply_linux \
    tests.linux.test_bootstrap_mutation_binding_linux \
    tests.linux.test_bootstrap_operational_acceptance_linux \
    tests.linux.test_bootstrap_stable_archive_linux \
    tests.linux.test_staged_manager_install_linux
