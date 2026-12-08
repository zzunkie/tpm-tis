#!/bin/sh
# Turn the rules secpolgenerate recorded during a learning boot (an image built
# with SECPOL=open; at-check.sh prints them between AT-POLICY begin/end) into
# the system policy for SECPOL=secure builds.
# Usage: policy-from-learning.sh <serial log of the learning boot> > qnx/image/at-policy.txt
set -eu
cat <<'HDR'
# AT system security policy (QNX secpol language), in force from the first
# line of the IFS startup script (mkqnximage --secpol=secure --policy=this).
#
# Made with QNX's own tooling: an image built with --secpol=open ran the whole
# AT boot (TPM checks, driver kills, fault injection, sealing, QTD floor, the
# verifier attesting over the network, a root login over ssh) while
# secpolgenerate recorded every privilege used (tools/policy-from-learning.sh).
# The only rule added by hand is the empty type rogue_t.
#
# A process may connect to a typed channel only with a channel_connect rule for
# that type. So only tabrm_t may reach the driver (/dev/tpm0), only attestd_t
# may reach tabrm (/dev/tpmrm0), and a root login over ssh (user_root_t, set by
# PAM) reaches neither. tpm_t is the only type that may map the TIS registers
# (0xfed40000-0xfed44fff); attestd_t may map only the event log copy the UEFI
# loader left at 0x10000000. Boot scripts run as root without a type and exit;
# everything they leave running has a type.
#
HDR
tr -d '\r' < "$1" | awk '/^AT-POLICY begin/ { f = 1; next } /^AT-POLICY end/ { f = 0 } f' |
	sed 's/^type tpm_t;$/type tpm_t;\
type rogue_t;      # stands in for a compromised application: no rules/'
