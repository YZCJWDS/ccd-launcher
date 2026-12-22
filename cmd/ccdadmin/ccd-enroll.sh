# ccd-enroll — one-shot device enrollment behind one CCD activation code.
#
# Installed root:root 0755 by CCD-Admin and reachable only through the forced
# command of a single activation code (authorized_keys option command=), as root
# through a sudoers rule that allows exactly this script. The lines above this
# comment are rendered with the deployment's values; nothing below them is
# configurable.
#
#   argv:  exactly one code id (16 lower-case hex characters)
#   stdin: exactly one line "ssh-ed25519 <68 base64 characters> <device name>"
#
#   OK <device key sha256 hex>                  enrolled, code consumed
#   OK already-authorized <device key sha256>   key present, code kept
#   ERR <reason>                                nothing changed
#
# Under the lock shared with CCD-Admin's own writes the order is: re-read the
# code, remove the code, add the device, and put the code back if adding the
# device fails. No crash can leave a code valid together with a device that
# the same code enrolled.
set -u
umask 077

id='-'; name='-'; fp='-'
fail() {
	printf 'ERR %s\n' "$1"
	[ -n "${LOG:-}" ] && [ -f "$LOG" ] && printf '%s refused %s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$id" "$name" "$1" >> "$LOG"
	exit 1
}
log() {
	[ -f "$LOG" ] && printf '%s %s %s %s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$id" "$name" "$fp" "${2:--}" >> "$LOG"
	true
}

[ "$(id -u)" -eq 0 ] || fail not-root
[ "$#" -eq 1 ] || fail bad-args
id="$1"
[[ "$id" =~ ^[0-9a-f]{16}$ ]] || fail bad-id
F="$TUNNEL_HOME/.ssh/authorized_keys"
C="$ENROLL_HOME/.ssh/authorized_keys"
[ -f "$F" ] || fail not-initialized
[ -f "$C" ] || fail not-initialized

# One bounded line that ends with a newline, then end of input. The device
# name starts with a letter, digit or underscore; the blob must have the fixed
# Ed25519 prefix.
IFS= read -r -n 300 -t 20 line
[ $? -eq 0 ] || fail no-input
line="${line%$'\r'}"
re_req='^ssh-ed25519 [A-Za-z0-9+/]{68} [A-Za-z0-9_][A-Za-z0-9._@-]{0,63}$'
[[ "$line" =~ $re_req ]] || fail bad-request
read -r _ blob name <<<"$line"
[[ "$blob" == AAAAC3NzaC1lZDI1NTE5AAAAI* ]] || fail bad-request
# Anything after the request is refused: a second line, a fragment without a
# newline (read returns 1 but has stored it), or an stdin left open.
IFS= read -r -t 2 extra
case $? in
	1) [ -n "$extra" ] && fail extra-input ;;
	*) fail extra-input ;;
esac
fp="$(printf '%s' "$blob" | base64 -d | sha256sum | cut -d' ' -f1)"

exec 9>>"$LOCK" || fail lock
flock -w 30 9 || fail busy

# Re-read the code under the lock: a concurrent enrollment may have consumed
# it, or it may have been revoked or have expired since OpenSSH accepted it.
# OpenSSH enforces expiry-time in the server's time zone; here the instant
# kept in the comment is compared in UTC.
code_line=''; exp='never'
re_head='^restrict,'
re_exp='expiry-time="[0-9]{14}",'
re_tail='command="sudo -n '"$HELPER"' '"$id"'" ssh-ed25519 [A-Za-z0-9+/]{68} ccd-code-'"$id"' [0-9]{10} exp=(never|[0-9]{10})( [A-Za-z0-9_][A-Za-z0-9._@-]{0,63})?$'
re_perm="$re_head$re_tail"
re_time="$re_head$re_exp$re_tail"
while IFS= read -r l || [ -n "$l" ]; do
	if [[ "$l" =~ $re_time ]]; then
		code_line="$l"; break
	fi
	if [[ "$l" =~ $re_perm ]]; then
		code_line="$l"; break
	fi
done < "$C"
[ -n "$code_line" ] || fail code-used
[[ "$code_line" =~ \ exp=([0-9]{10})(\ |$) ]] && exp="${BASH_REMATCH[1]}"
if [ "$exp" != never ]; then
	[ "$(date +%s)" -lt "$exp" ] || fail code-expired
fi

if grep -qF -- "$blob" "$F"; then
	log already-authorized
	printf 'OK already-authorized %s\n' "$fp"
	exit 0
fi

devline="restrict,port-forwarding,permitopen=\"127.0.0.1:$TUNNEL_PORT\",command=\"/bin/false\" ssh-ed25519 $blob $name"
sum0="$(sha256sum "$F" | cut -d' ' -f1)"
size0="$(wc -c < "$F")"

# 1. Consume the code, and prove that it is gone before anything is granted.
tmp="$(mktemp "$ENROLL_HOME/.ssh/.authorized_keys.XXXXXX")" || fail tmp
grep -vxF -- "$code_line" "$C" > "$tmp" || :
# Readable by the enrollment account, because sshd opens the file as that
# account; writable by root only.
chown "root:$(id -gn "$ENROLL_USER")" "$tmp" && chmod 640 "$tmp" || { rm -f "$tmp"; fail consume-failed; }
mv -f "$tmp" "$C" || { rm -f "$tmp"; fail consume-failed; }
grep -qxF -- "$code_line" "$C" && fail consume-failed

# 2. Add the device with the same restricted line CCD-Admin writes, and prove
#    that the line is there. If not, put the file and the code back so the
#    device can retry with the same code.
if ! { printf '%s\n' "$devline" >> "$F" && chown "$TUNNEL_USER:$TUNNEL_USER" "$F" && chmod 600 "$F" && grep -qxF -- "$devline" "$F"; }; then
	truncate -s "$size0" "$F"
	printf '%s\n' "$code_line" >> "$C"
	if [ "$(sha256sum "$F" | cut -d' ' -f1)" = "$sum0" ] && grep -qxF -- "$code_line" "$C"; then
		log write-failed restored
		fail write-failed
	fi
	log write-failed restore-failed
	fail write-failed-norestore
fi

log enrolled
printf 'OK %s\n' "$fp"
