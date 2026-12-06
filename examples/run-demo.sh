#!/bin/sh
# All runs use NEW temporary copies and a public, synthetic passphrase.
set -eu
umask 077
here=$(CDPATH='' cd -P "$(dirname "$0")" && pwd)
bin=${COSVEIL_BIN:-}
if [ -z "$bin" ]; then
    for candidate in "$here/../target/release/cosveil" "$here/../target/release/cosveil.exe" cosveil; do
        if command -v "$candidate" >/dev/null 2>&1; then bin=$candidate; break; fi
    done
fi
fail() { printf 'Demo stopped: %s\n' "$*" >&2; exit 1; }
edit_capacity() {
    # Git for Windows' sed otherwise strips every CR from a Windows checkout.
    # BSD/POSIX sed on Unix already preserves CR and may not accept -b.
    if sed -b '' /dev/null >/dev/null 2>&1; then
        sed -b 's/return 24/return 36/' "$1"
    else
        sed 's/return 24/return 36/' "$1"
    fi
}
[ -n "$bin" ] && command -v "$bin" >/dev/null 2>&1 || fail 'Build with cargo build --locked --release or set COSVEIL_BIN to the extracted executable.'
command -v git >/dev/null 2>&1 || fail 'Git is required on PATH.'
work=$(mktemp -d "${TMPDIR:-/tmp}/cosveil-demo-XXXXXXXX")
printf '100%% synthetic. Only disposable copies below %s will be edited.\n' "$work"
COSVEIL_PASSPHRASE='synthetic-public-demo-only'
export COSVEIL_PASSPHRASE

example() (
    name=$1 target=$2 resource=$3 extension=$4
    dir=$work/$name repo=$work/$name/original shadow=$work/$name/shadow handoff=$work/$name/handoff
    mkdir "$dir"
    # Copy only fixture inputs, not local .env files, vaults, Git history or build products.
    while IFS= read -r entry; do
        case $entry in "$name"/*)
            dest=$repo/${entry#*/}
            mkdir -p "$(dirname "$dest")"
            cp "$here/$entry" "$dest"
        ;; esac
    done < "$here/demo-inputs.txt"
    git -C "$repo" init --quiet --template=

    printf '[%s] 1/4  Initialize the copy, seal the vault and export the editable slice.\n' "$name"
    "$bin" init "$repo" >/dev/null
    "$bin" vault lock --repo "$repo"
    "$bin" export "$repo" --out "$shadow" --level l3 --only "$target" --only "$resource" --deps skeleton
    "$bin" status "$repo" > "$dir/status.txt"
    grep -Eq '[1-9][0-9]* read-only skeletons' "$dir/status.txt" || fail 'No read-only dependency in slice.'

    printf '[%s] 2/4  Publish a Git-free handoff; inspect those exact files.\n' "$name"
    "$bin" handoff --repo "$repo" --from "$shadow" --out "$handoff"
    [ ! -e "$handoff/.git" ] && [ ! -e "$handoff/.cosveil" ] || fail 'Private metadata reached the handoff.'
    "$bin" audit "$handoff" --vault "$repo/.cosveil/vault.json" --config "$repo/.cosveil/config.toml" --html "$dir/audit.html"
    [ -s "$dir/audit.html" ] || fail 'No audit certificate.'

    printf '[%s] 3/4  Translate a question and a simulated reply, entirely offline.\n' "$name"
    alias_name=$("$bin" prompt --repo "$repo" --mask --text 'MooringPolicy')
    [ -n "$alias_name" ] && [ "$alias_name" != MooringPolicy ] || fail 'Type was not masked.'
    question=$("$bin" prompt --repo "$repo" --mask --text 'Raise the capacity in MooringPolicy.')
    reply=$("$bin" prompt --repo "$repo" --unmask --text "I changed $alias_name.")
    case $question in *"$alias_name"*) ;; *) fail 'Question did not use the type alias.' ;; esac
    [ "$reply" = 'I changed MooringPolicy.' ] || fail 'Reply did not round-trip.'
    printf '  outbound: %s\n  inbound:  %s\n' "$question" "$reply"

    printf '[%s] 4/4  Return one line from the handoff, preview, then apply.\n' "$name"
    # Only known, controlled fixture filenames are enumerated here.
    find "$handoff" -type f -name "*.$extension" -print > "$dir/sources.txt"
    while IFS= read -r file; do
        if grep -Fq 'return 24' "$file"; then printf '%s\n' "$file"
        else [ "$?" -eq 1 ] || fail "Cannot inspect $file"; fi
    done < "$dir/sources.txt" > "$dir/rules.txt"
    [ "$(wc -l < "$dir/rules.txt")" -eq 1 ] || fail 'Expected exactly one editable capacity rule.'
    IFS= read -r edit < "$dir/rules.txt"
    grep -Fq "$alias_name" "$edit" || fail 'Chat and exported type names disagree.'
    rel=${edit#"$handoff"/}
    # Simulate the small unified diff a web reviewer would return, in shadow vocabulary.
    printf '%s\n' "--- a/$rel" "+++ b/$rel" > "$dir/reply.diff"
    awk '/return 24/ { sub(/\r$/, ""); old=$0; sub(/return 24/, "return 36"); printf "@@ -%d +%d @@\n-%s\n+%s\n", NR, NR, old, $0 }' "$edit" >> "$dir/reply.diff"
    edit_capacity "$repo/$target" > "$dir/expected"
    "$bin" ingest --repo "$repo" --from "$shadow" --patch "$dir/reply.diff" --dry-run
    cmp "$edit" "$shadow/$rel" || fail 'Preview modified the shadow.'
    cmp "$repo/$target" "$here/$name/$target" || fail 'Preview modified the original.'
    "$bin" ingest --repo "$repo" --from "$shadow" --patch "$dir/reply.diff" --apply
    cmp "$repo/$target" "$dir/expected" || fail 'Incorrect restored source.'
    "$bin" vault status --repo "$repo" > "$dir/vault-status.txt"
    grep -q '^Vault: locked ' "$dir/vault-status.txt" || fail 'Vault did not remain locked.'
    printf '  audit: %s/audit.html\n' "$dir"
)

example demo-java-spring src/main/java/demo/harbor/MooringPolicy.java src/main/resources java
example demo-go-service mooring/policy.go settings.properties go
example demo-python-fastapi mooring/policy.py contracts/night.proto py
printf 'Three round trips passed. Inspect the audit.html files under %s; delete that temporary directory when finished.\n' "$work"
