#!/usr/bin/env bash
# enable CZ.NIC Labs COPR Fedora/EPEL/OpenSUSE repos - see https://copr.fedorainfracloud.org/groups/g/cznic/coprs/
set -e

REPO=$1
if [ -z "${REPO}" ]; then
    echo "usage: $0 REPOSITORY"
    echo -e "\nPlease see: https://copr.fedorainfracloud.org/groups/g/cznic/coprs/"
    exit 1
fi
if [ "$(whoami)" != "root" ]; then
    echo "ERROR: this script must be run as ROOT"
    echo -e "\nTry running with sudo:\n\n    sudo $0\n"
    exit 2
fi

. /etc/os-release

DISTRO="$ID"
CODENAME="${VERSION_CODENAME:-$VERSION_ID}"

echo "Enabling $REPO repo on $DISTRO $CODENAME..."
case "$DISTRO" in
    fedora|almalinux|rhel)
        dnf -y install 'dnf-command(copr)'
        if [[ "$DISTRO" != "fedora" ]]; then
            dnf -y install epel-release || true
        fi
        dnf -y copr enable "@cznic/$REPO"
        ;;

    opensuse-tumbleweed|opensuse-leap)
        if [[ "$DISTRO" == "opensuse-leap" ]]; then
            DISTRO="$DISTRO-${CODENAME}"
        fi
        rpm --import https://download.copr.fedorainfracloud.org/results/@cznic/${REPO}/pubkey.gpg
        zypper --non-interactive addrepo --refresh \
            "https://copr.fedorainfracloud.org/coprs/g/cznic/${REPO}/repo/${DISTRO}/group_cznic-${REPO}-${DISTRO}.repo"
        zypper --non-interactive refresh
        ;;

    *)
        echo "Unsupported distribution: $DISTRO"
        exit 1
        ;;
esac
