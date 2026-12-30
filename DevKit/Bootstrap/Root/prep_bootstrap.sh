#!/bin/sh

if [ -x /usr/libexec/firmware ]; then
    /usr/libexec/firmware
fi
/usr/sbin/pwd_mkdb -p /etc/master.passwd >/dev/null 2>&1
if [ -x /Library/dpkg/info/debianutils.postinst ]; then
    /Library/dpkg/info/debianutils.postinst configure 99999
fi
if [ -x /Library/dpkg/info/apt.postinst ]; then
    /Library/dpkg/info/apt.postinst configure 999999
fi
if [ -x /Library/dpkg/info/dash.postinst ]; then
    /Library/dpkg/info/dash.postinst configure 999999
fi
if [ -x /Library/dpkg/info/zsh.postinst ]; then
    /Library/dpkg/info/zsh.postinst configure 999999
fi
if [ -x /Library/dpkg/info/bash.postinst ]; then
    /Library/dpkg/info/bash.postinst configure 999999
fi
if [ -x /Library/dpkg/info/vi.postinst ]; then
    /Library/dpkg/info/vi.postinst configure 999999
fi

/usr/sbin/pwd_mkdb -p /etc/master.passwd

if [ -x /usr/bin/zsh ]; then
    /usr/bin/chsh -s /usr/bin/zsh mobile
    /usr/bin/chsh -s /usr/bin/zsh root
fi

PASSWORD1="${RELAXIN_DEFAULT_PASSWORD:-}"
if [ -z "$PASSWORD1" ] && [ -z "$NO_PASSWORD_PROMPT" ]; then
    PASSWORDS=""
    PASSWORD2=""
    while [ -z "$PASSWORD1" ] || [ ! "$PASSWORD1" = "$PASSWORD2" ]; do
            PASSWORDS="$(/usr/bin/uialert -b "${RELAXIN_PASSWORD_BODY:-In order to use command line tools after jailbreaking, you will need to set a terminal passcode. (This cannot be empty)}" --secure "${RELAXIN_PASSWORD_FIELD:-Password}" --secure "${RELAXIN_REPEAT_PASSWORD_FIELD:-Repeat Password}" -p "${RELAXIN_SET_PASSWORD_BUTTON:-Set}" "${RELAXIN_SET_PASSWORD_TITLE:-Set Password}")"
            PASSWORD1="$(printf "%s\n" "$PASSWORDS" | /usr/bin/sed -n '1 p')"
            PASSWORD2="$(printf "%s\n" "$PASSWORDS" | /usr/bin/sed -n '2 p')"
    done
fi
if [ -n "$PASSWORD1" ]; then
    printf "%s\n" "$PASSWORD1" | /usr/sbin/pw usermod mobile -h 0 || exit $?
fi

rm -f /prep_bootstrap.sh
