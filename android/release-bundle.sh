#!/bin/bash
# Builds the signed Play release bundle (.aab). See README.md, "The Play release bundle".
set -euo pipefail
cd "$(dirname "$0")"

allow_dirty=no
if [ "${1:-}" = "--allow-dirty" ]; then allow_dirty=yes; shift; fi
if [ "$allow_dirty" = no ] && [ -n "$(git status --porcelain)" ]; then
  echo "Uncommitted changes: the bundle would name a commit it was not built from." >&2
  exit 1
fi

export FERRUM_UPLOAD_KEYSTORE="${FERRUM_UPLOAD_KEYSTORE:-$HOME/.ferrum-signing/ferrum-upload.jks}"
[ -f "$FERRUM_UPLOAD_KEYSTORE" ] || { echo "No upload key at $FERRUM_UPLOAD_KEYSTORE" >&2; exit 1; }
if [ -z "${FERRUM_UPLOAD_PASSWORD:-}" ]; then
  FERRUM_UPLOAD_PASSWORD="$(security find-generic-password -a upload -s ferrum-authenticator-upload-key -w)"
fi
export FERRUM_UPLOAD_PASSWORD
export JAVA_HOME="${JAVA_HOME:-$(/usr/libexec/java_home -v 17)}"
export ANDROID_HOME="${ANDROID_HOME:-/usr/local/share/android-commandlinetools}"

# No daemon: a daemon would keep the password in its environment after the build.
./gradlew --no-daemon :app:bundleRelease "$@"

aab=app/build/outputs/bundle/release/app-release.aab
verdict="$("$JAVA_HOME/bin/jarsigner" -verify "$aab" || true)"
case "$verdict" in *"jar verified"*) ;; *) echo "Not signed: $aab" >&2; exit 1 ;; esac
"$JAVA_HOME/bin/keytool" -printcert -jarfile "$aab" | grep -E 'Owner:|SHA256:'
echo "$PWD/$aab"
