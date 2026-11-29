#!/usr/bin/env bash
# CI step: A platform added at a re-read of the configuration passes the start's own checks in the engine image as built
# The platform re-read (engineVersion 53; docs/adr/0064, section 5), in the
# engine image as built, under the settings image-sandbox-start.sh finds
# give bubblewrap enforced, with measureSandboxAtStart on, a filesystem store
# and synthetic platforms whose sources are never launched:
#
# - The gateway starts with one platform, records (user engine-1, its
#   credentials owned by uid 65601), and says it measured records/live
#   workspace-write bubblewrap enforced.
# - The mounted file is rewritten (a temporary file moved over it) to add
#   tickets (user engine-2, credentials owned by uid 65602), and the gateway
#   is sent SIGHUP. stderr says the re-read applied one platform added;
#   /posture's configuration line names 2 platforms and the file's SHA-256,
#   and its programs list tickets/live as workspace-write bubblewrap
#   enforced, which /posture measures at each request as the source's user
#   with the image's bubblewrap; the operator journal gains one
#   platform-reread entry, applied, naming tickets; and tickets/live is
#   served: /acquire answered "unknown source: tickets/live" before the add,
#   and after it the same request, which names a trail, is refused at the
#   trail (the gateway names no witness), the step after the source is
#   found and before anything runs.
# - The file is rewritten again to add visits, whose user is engine-1,
#   records's (credentials owned by uid 65601, so that the ownership check
#   holds and the duplicate-user check of engineRefusals is the one that
#   refuses), and the gateway is sent SIGHUP. stderr says the re-read was
#   refused, naming visits and records; /posture still names 2 platforms
#   and says the last re-read was refused; the journal gains a refused entry
#   naming visits; /acquire still answers "unknown source: visits/live".
# - gateway verify, pinned to the key keygen reported and requiring the
#   operator journal, passes over the store.
#
# /posture and /acquire are read inside the container's network namespace
# (nsenter, as root on the host): the gateway listens on loopback. The
# watcher reads the file's digest every 5 seconds; it may run a re-read
# before the SIGHUP does, and the SIGHUP then re-reads the same file. Each
# change is held to exactly one entry and one stderr line of its own
# outcome; a second re-read of a file already applied is an applied one
# that adds and removes nothing, and of a file refused another refusal of
# the same platform. A host on which the launcher falls back fails this
# step, as image-sandbox-start.sh does.
set -e
dir="$(mktemp -d)"
containers=()
cleanup() {
  for c in "${containers[@]}"; do docker rm -f "${c}" >/dev/null 2>&1 || true; done
  sudo chown -R "$(id -u):$(id -g)" "${dir}"
  rm -rf "${dir}"
}
trap cleanup EXIT
mkdir -p "${dir}/etc" "${dir}/catalog" "${dir}/secrets" "${dir}/state"
declare -A bindings
for name in records tickets visits; do
  printf '{"bindingVersion":"1","platform":"%s","operations":{"live":{"shape":"http","endpoint":"https://%s.example/api","paths":["/health"],"methods":["GET"],"bearer":"API_TOKEN","checkPath":"/health","licence":"MIT"}}}' "${name}" "${name}" > "${dir}/catalog/${name}.json"
  bindings[${name}]="${name}@sha256:$(sha256sum "${dir}/catalog/${name}.json" | cut -d ' ' -f 1)"
  printf '%s' '{"API_TOKEN":"synthetic-token"}' > "${dir}/secrets/${name}.json"
  chmod 0600 "${dir}/secrets/${name}.json"
done
chmod 0700 "${dir}/state"
# The configuration naming the platforms given as name:user, written to a
# temporary file beside engine.json, root's as the start holds it, and
# moved over it: the gateway never reads a half-written file.
configure() {
  local entry platforms=""
  for entry in "$@"; do
    platforms+="${platforms:+,}$(printf '"%s":{"binding":"%s","credentials":{"live":{"file":"/run/secrets/%s.json"}},"user":"%s"}' "${entry%%:*}" "${bindings[${entry%%:*}]}" "${entry%%:*}" "${entry#*:}")"
  done
  printf '{"engineVersion":"53","authority":"gateway:ci","seed":"/var/lib/engine/gateway.seed","store":"/var/lib/engine/store","registry":"/var/lib/engine/registry.jsonl","decisionRecords":"/var/lib/engine/decisions","listen":"127.0.0.1:8787","catalog":"/srv/catalog","adapters":"/usr/local/bin","measureSandboxAtStart":true,"platforms":{%s}}' "${platforms}" > "${dir}/next.json"
  digest="$(sha256sum "${dir}/next.json" | cut -d ' ' -f 1)"
  sudo install -o 0 -g 0 -m 0644 "${dir}/next.json" "${dir}/etc/.engine.json.next"
  sudo mv -f "${dir}/etc/.engine.json.next" "${dir}/etc/engine.json"
}
# The owners the engine holds each file to: the catalog and the
# credentials' directory root's, each credential its platform user's alone
# (visits's engine-1's, records's user), the state directory the signer's.
sudo chown -R 0:0 "${dir}/etc" "${dir}/catalog" "${dir}/secrets"
sudo chown 65601:65601 "${dir}/secrets/records.json" "${dir}/secrets/visits.json"
sudo chown 65602:65602 "${dir}/secrets/tickets.json"
sudo chown 65532:65532 "${dir}/state"
configure records:engine-1
mounts=(-v "${dir}/state:/var/lib/engine" -v "${dir}/etc:/etc/engine:ro" -v "${dir}/catalog:/srv/catalog:ro" -v "${dir}/secrets:/run/secrets:ro")
public_key="$(docker run --rm "${mounts[@]}" engine:ci keygen /var/lib/engine/gateway.seed | awk '$1 == "publicKey" { print $2 }')"
[ -n "${public_key}" ] || { echo "gateway keygen reported no public key"; exit 1; }

# The settings under which image-sandbox-start.sh finds the launcher
# enforcing; the step fails here where they do not, as that step does.
relaxed=(seccomp=unconfined systempaths=unconfined)
security="$(docker info --format '{{json .SecurityOptions}}')"
case "${security}" in *name=apparmor*) relaxed+=(apparmor=unconfined) ;; esac
case "${security}" in *name=selinux*) relaxed+=(label=disable) ;; esac
opts=()
for o in "${relaxed[@]}"; do opts+=(--security-opt "${o}"); done
want="workspace-write bubblewrap enforced"
measured="$(docker run --rm "${opts[@]}" "${mounts[@]}" engine:ci posture --config /etc/engine/engine.json |
  awk '$1 == "records/live" && $2 == "adapter" { print $3, $4, $5; exit }')"
[ "${measured}" = "${want}" ] || { echo "under ${relaxed[*]} posture says ${measured:-nothing} for records/live, not ${want}: the launcher falls back on this host (image-sandbox-start.sh says why)"; exit 1; }

c="$(docker run -d "${opts[@]}" "${mounts[@]}" engine:ci serve --config /etc/engine/engine.json)"
containers+=("${c}")
for _ in $(seq 1 90); do
  log="$(docker logs "${c}" 2>&1)"
  printf '%s\n' "${log}" | grep -q '^gateway on http://' && break
  [ "$(docker inspect -f '{{.State.Running}}' "${c}")" = true ] || { echo "the gateway did not start: ${log}"; exit 1; }
  sleep 1
done
printf '%s\n' "${log}" | grep -q '^gateway on http://' || { echo "the gateway neither served nor exited: ${log}"; exit 1; }
printf '%s\n' "${log}" | grep -qx "start: measureSandboxAtStart: measured records/live ${want}" || { echo "the start did not measure records/live as ${want}: ${log}"; exit 1; }
pid="$(docker inspect -f '{{.State.Pid}}' "${c}")"
nsenter="$(command -v nsenter)" curl="$(command -v curl)"
# GET path, or POST path with the body given, inside the container's
# network namespace: the answer's body, then its status on a line of its own.
http() {
  if [ $# -gt 1 ]; then
    sudo "${nsenter}" -t "${pid}" -n "${curl}" -s -w '\n%{http_code}' -H 'Content-Type: application/json' --data-binary "$2" "http://127.0.0.1:8787$1"
  else
    sudo "${nsenter}" -t "${pid}" -n "${curl}" -s -w '\n%{http_code}' "http://127.0.0.1:8787$1"
  fi
}
trail="$(printf '%032d' 0)"
acquire() { http /acquire "{\"session\":\"reread-1\",\"source\":\"$1/live\",\"trail\":\"${trail}\"}"; }
# What the posture says, one line each: the configuration line's reason,
# then each program as source, mode, backend and state.
posture() {
  http /posture | sed '$d' | python3 -c '
import json, sys
report = json.load(sys.stdin)
print(next((p["reason"] for p in report["protections"] if p["name"] == "configuration"), "no configuration line"))
for p in report.get("programs", []):
    print(p["source"], p["mode"], p["backend"], p["state"])'
}
# The operator journal's platform-reread entries, one line each: outcome,
# the added platforms joined by commas, the removed, the config digest.
entries() {
  sudo cat "${dir}/state/store/journals/operator.jsonl" 2>/dev/null | python3 -c '
import json, sys
def bodies(v):
    if isinstance(v, dict):
        if v.get("kind") == "platform-reread":
            yield v
        for x in v.values():
            yield from bodies(x)
    elif isinstance(v, list):
        for x in v:
            yield from bodies(x)
for line in sys.stdin:
    if line.strip():
        for b in bodies(json.loads(line)):
            names = lambda k: ",".join(p["platform"] for p in b[k]) or "-"
            print(b["outcome"], names("added"), names("removed"), b["config"])'
}
reread_lines() { docker logs "${c}" 2>&1 | grep '^reread: ' || true; }
# The re-read of the file just configured: SIGHUP, then the stderr lines
# and journal entries it added, once one is there and one watcher interval
# has passed, in ${lines} and ${added}.
reread() {
  local before_lines before_entries
  before_lines="$(reread_lines | wc -l)" before_entries="$(entries | wc -l)"
  docker kill -s HUP "${c}" >/dev/null
  for _ in $(seq 1 60); do
    [ "$(reread_lines | wc -l)" -gt "${before_lines}" ] && break
    sleep 1
  done
  sleep 6
  lines="$(reread_lines | tail -n +"$((before_lines + 1))")"
  added="$(entries | tail -n +"$((before_entries + 1))")"
  [ -n "${lines}" ] || { echo "no re-read was said on stderr after SIGHUP: $(docker logs "${c}" 2>&1)"; exit 1; }
}

out="$(posture)"
printf '%s\n' "${out}" | head -n 1 | grep -q 'names 1 platforms; .*no re-read has run since the start' || { echo "posture's configuration line at the start: ${out}"; exit 1; }
printf '%s\n' "${out}" | grep -qx "records/live ${want}" || { echo "posture at the start does not say records/live ${want}: ${out}"; exit 1; }
out="$(acquire tickets)"
printf '%s\n' "${out}" | grep -q 'unknown source: tickets/live' || { echo "before the add, /acquire of tickets/live answered: ${out}"; exit 1; }

# The add.
configure records:engine-1 tickets:engine-2
applied="${digest}"
reread
[ "$(printf '%s\n' "${lines}" | grep -cx "reread: applied: 1 platforms added (tickets), 0 removed; the configuration in force has SHA-256 ${applied}")" = 1 ] || { echo "stderr does not say the add was applied once: ${lines}"; exit 1; }
if printf '%s\n' "${lines}" | grep -vx "reread: applied: 1 platforms added (tickets), 0 removed; the configuration in force has SHA-256 ${applied}" |
  grep -vqx "reread: applied: 0 platforms added, 0 removed; the configuration in force has SHA-256 ${applied}"; then
  echo "the add's re-read said something else: ${lines}"; exit 1
fi
[ "$(printf '%s\n' "${added}" | grep -cx "applied tickets - ${applied}")" = 1 ] || { echo "the journal does not hold one applied entry naming tickets: ${added}"; exit 1; }
if printf '%s\n' "${added}" | grep -vx "applied tickets - ${applied}" | grep -vqx "applied - - ${applied}"; then echo "the add journaled something else: ${added}"; exit 1; fi
[ "$(printf '%s\n' "${added}" | wc -l)" = "$(printf '%s\n' "${lines}" | wc -l)" ] || { echo "the add's stderr lines and journal entries differ in number: ${lines} / ${added}"; exit 1; }
out="$(posture)"
printf '%s\n' "${out}" | head -n 1 | grep -q "^the configuration in force has SHA-256 ${applied}; .* names 2 platforms; .*was applied$" || { echo "posture's configuration line after the add: ${out}"; exit 1; }
printf '%s\n' "${out}" | grep -qx "tickets/live ${want}" || { echo "posture after the add does not say tickets/live ${want}: ${out}"; exit 1; }
printf '%s\n' "${out}" | grep -qx "records/live ${want}" || { echo "posture after the add does not say records/live ${want}: ${out}"; exit 1; }
out="$(acquire tickets)"
printf '%s\n' "${out}" | grep -q 'trail: this gateway names no witness for the trail' || { echo "after the add, /acquire of tickets/live answered: ${out}"; exit 1; }

# The refusal: visits's user is records's.
configure records:engine-1 tickets:engine-2 visits:engine-1
refused="${digest}"
reread
printf '%s\n' "${lines}" | grep -q '^reread: refused: .*platform visits: user engine-1 is also platform records'"'"'s; .*; nothing was changed$' || { echo "stderr does not say the duplicate user refused the re-read: ${lines}"; exit 1; }
if printf '%s\n' "${lines}" | grep -vq '^reread: refused: .*platform visits: user engine-1 is also platform records'"'"'s'; then echo "the refused re-read said something else: ${lines}"; exit 1; fi
printf '%s\n' "${added}" | grep -qx "refused visits - ${refused}" || { echo "the journal holds no refused entry naming visits: ${added}"; exit 1; }
if printf '%s\n' "${added}" | grep -vqx "refused visits - ${refused}"; then echo "the refusal journaled something else: ${added}"; exit 1; fi
[ "$(printf '%s\n' "${added}" | wc -l)" = "$(printf '%s\n' "${lines}" | wc -l)" ] || { echo "the refusal's stderr lines and journal entries differ in number: ${lines} / ${added}"; exit 1; }
out="$(posture)"
printf '%s\n' "${out}" | head -n 1 | grep -q "^the configuration in force has SHA-256 ${applied}; .* names 2 platforms; .*was refused: the added platforms did not pass the start's checks; nothing was changed$" || { echo "posture's configuration line after the refusal: ${out}"; exit 1; }
if printf '%s\n' "${out}" | grep -q '^visits/live '; then echo "posture after the refusal lists visits/live: ${out}"; exit 1; fi
out="$(acquire visits)"
printf '%s\n' "${out}" | grep -q 'unknown source: visits/live' || { echo "after the refusal, /acquire of visits/live answered: ${out}"; exit 1; }

docker stop "${c}" >/dev/null
out="$(printf '%s' "${public_key}" | docker run --rm -i "${mounts[@]}" engine:ci verify --require-journal operator /var/lib/engine/store /var/lib/engine/registry.jsonl gateway:ci /var/lib/engine/decisions 2>&1)" || { echo "gateway verify over the store failed: ${out}"; exit 1; }
echo "image-platform-reread: tickets added at SIGHUP under ${relaxed[*]} and served, posture measuring tickets/live ${want}; visits refused as engine-1, records's user; $(entries | wc -l) platform-reread entries; gateway verify passes"
