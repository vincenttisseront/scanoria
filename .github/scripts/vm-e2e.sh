#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Vincent Tisseront
#
# Test de bout en bout de l'appliance dans QEMU/KVM (docs/TESTING.md § 4) :
#   vm-e2e.sh fresh  ISO RÉPERTOIRE
#       installation de l'ISO, premier démarrage, selftest (iso-boot-test.sh),
#       puis modules installés et analyse du dépôt témoin Python ;
#   vm-e2e.sh update ISO_PRÉCÉDENTE LOT_SIGNÉ X.Y.Z RÉPERTOIRE
#       installation de la version précédente publiée, mise à jour par le lot
#       signé X.Y.Z téléversé dans la console, puis la même analyse.
# Le parcours lui-même est tests/lib/vm_e2e.py, lancé par iso-boot-test.sh
# pendant que la machine tourne (ISO_BOOT_HOOK). Il aurait attrapé l'erreur
# EROFS du runner (1.0.7), invisible hors de systemd.
set -euo pipefail

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
die() { echo "::error::vm-e2e: $*" >&2; exit 1; }

mode=${1:-}
case "$mode" in
	fresh)
		[[ $# -eq 3 ]] || die "usage : vm-e2e.sh fresh ISO RÉPERTOIRE"
		iso=$2 work=$3
		;;
	update)
		[[ $# -eq 5 ]] || die "usage : vm-e2e.sh update ISO_PRÉCÉDENTE LOT_SIGNÉ X.Y.Z RÉPERTOIRE"
		iso=$2 work=$5
		bundle=$(realpath "$3")
		[[ "$4" =~ ^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$ ]] || die "version invalide : $4"
		"$root/.github/scripts/verify-release-assets.sh" "$bundle" "$4" "$root/update-pubkey.pem"
		export VM_E2E_UPDATE="$bundle" VM_E2E_EXPECT_VERSION="$4"
		;;
	*) die "mode inconnu : ${mode:-(aucun)} (fresh ou update)" ;;
esac
export ISO_BOOT_HOOK="python3 $root/tests/lib/vm_e2e.py"
exec "$root/.github/scripts/iso-boot-test.sh" "$iso" "$work"
