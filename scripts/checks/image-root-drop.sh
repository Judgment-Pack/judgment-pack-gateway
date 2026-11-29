#!/usr/bin/env bash
# CI step: A signer started as root with engineUser drops to it on every thread, and still switches each source to its platform's user
# engineUser (engineVersion 53; docs/adr/0065-a-signer-started-as-root-drops-to-the-engine-user-on-every-thread.md),
# in the engine image as built, with one synthetic platform whose source is
# never launched:
#
# - serve --config run as uid 0 with engineUser "engine" serves, says the
#   drop in its start line, and the kernel's status of its process and of
#   every one of its threads, read from the host, says uid and gid 65532
#   four times, group 65532 alone, CAP_SETUID, CAP_SETGID and CAP_KILL
#   alone in the effective, permitted and bounding sets, and nothing
#   inheritable or ambient;
# - gateway posture run as uid 0 with the same configuration drops as serve
#   does, reports signer-root-drop enforced, and judges the platform-user
#   switch and the source's sandbox as the default layout does (the image's
#   own user, file capabilities, the same configuration);
# - run as uid 0 with a platform whose user is the engine user, the start
#   drops and is then refused by the non-root checks, unchanged, at the
#   platform check (the signer's own user), with no store made. The engine
#   user is engine, as the image lays the state directory and the 0700
#   gateway binary out for it: a drop to another user is refused earlier,
#   since that user cannot read the binary or reach the seed;
#   run as uid 0 without engineUser or rootSigner, it is refused as before.
set -e
image="${ENGINE_IMAGE:-engine:ci}"
dir="$(mktemp -d)"
containers=()
cleanup() {
  for c in "${containers[@]}"; do docker rm -f "${c}" >/dev/null 2>&1 || true; done
  sudo chown -R "$(id -u):$(id -g)" "${dir}"
  rm -rf "${dir}"
}
trap cleanup EXIT
mkdir -p "${dir}/etc" "${dir}/catalog" "${dir}/secrets" "${dir}/state"
printf '%s' '{"bindingVersion":"1","platform":"records","operations":{"live":{"shape":"http","endpoint":"https://records.example/api","paths":["/health"],"methods":["GET"],"bearer":"API_TOKEN","checkPath":"/health","licence":"MIT"}}}' > "${dir}/catalog/records.json"
binding="records@sha256:$(sha256sum "${dir}/catalog/records.json" | cut -d ' ' -f 1)"
printf '%s' '{"API_TOKEN":"synthetic-token"}' > "${dir}/secrets/records.json"
chmod 0600 "${dir}/secrets/records.json"
chmod 0700 "${dir}/state"
config() {
  printf '{"engineVersion":"%s","authority":"gateway:ci","seed":"/var/lib/engine/gateway.seed","store":"/var/lib/engine/store","registry":"/var/lib/engine/registry.jsonl","decisionRecords":"/var/lib/engine/decisions","listen":"127.0.0.1:8787","catalog":"/srv/catalog","adapters":"/usr/local/bin"%s,"platforms":{"records":{"binding":"%s","credentials":{"live":{"file":"/run/secrets/records.json"}},"user":"%s"}}}' "$1" "$2" "${binding}" "${4:-engine-1}" > "${dir}/etc/$3"
}
config 53 ',"engineUser":"engine"' dropped.json
config 53 ',"engineUser":"engine"' platform-user.json engine
config 53 '' plain.json
# The owners the engine holds each file to, as image-sandbox-start.sh: the
# catalog and the credentials' directory root's, the credential the
# platform user's alone, the state directory the signer's.
sudo chown -R 0:0 "${dir}/etc" "${dir}/catalog" "${dir}/secrets"
sudo chown 65601:65601 "${dir}/secrets/records.json"
sudo chown 65532:65532 "${dir}/state"
mounts=(-v "${dir}/state:/var/lib/engine" -v "${dir}/etc:/etc/engine:ro" -v "${dir}/catalog:/srv/catalog:ro" -v "${dir}/secrets:/run/secrets:ro")
docker run --rm "${mounts[@]}" "${image}" keygen /var/lib/engine/gateway.seed >/dev/null

# serve --config <file> with the docker run options after it: 0 once it
# serves, with its container in ${c}, left running; 1 once it has exited,
# with its exit code in ${exited}; its logs are in ${log}.
serve() {
  local config=$1
  shift
  c="$(docker run -d "$@" "${mounts[@]}" "${image}" serve --config "/etc/engine/${config}")"
  containers+=("${c}")
  for _ in $(seq 1 90); do
    log="$(docker logs "${c}" 2>&1)"
    if printf '%s\n' "${log}" | grep -q '^gateway on http://'; then return 0; fi
    if [ "$(docker inspect -f '{{.State.Running}}' "${c}")" != true ]; then
      log="$(docker logs "${c}" 2>&1)"
      exited="$(docker inspect -f '{{.State.ExitCode}}' "${c}")"
      return 1
    fi
    sleep 1
  done
  echo "serve --config ${config} neither served nor exited: ${log}"
  exit 1
}
# The posture lines and the source's entry under the docker run options given.
posture() {
  docker run --rm "$@" "${mounts[@]}" "${image}" posture --config /etc/engine/dropped.json |
    awk '$1 == "source-user-switch" || $1 == "signer-root-drop" { print $1, $2 } $1 == "records/live" && $2 == "adapter" { print $1, $3, $4, $5 }'
}

serve dropped.json --user 0 || { echo "run as root with engineUser the engine did not start: ${log}"; exit 1; }
printf '%s\n' "${log}" | grep -q '^start: engineUser: dropped root to engine (uid 65532, gid 65532, groups 65532) on all [0-9]* threads, holding CAP_SETUID, CAP_SETGID and CAP_KILL alone' || { echo "the start does not say the drop: ${log}"; exit 1; }
pid="$(docker inspect -f '{{.State.Pid}}' "${c}")"
want=$'Uid:\t65532\t65532\t65532\t65532\nGid:\t65532\t65532\t65532\t65532\nGroups:\t65532\nCapInh:\t0000000000000000\nCapPrm:\t00000000000000e0\nCapEff:\t00000000000000e0\nCapBnd:\t00000000000000e0\nCapAmb:\t0000000000000000'
threads=0
for status in "/proc/${pid}/status" "/proc/${pid}"/task/*/status; do
  got="$(sudo grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb):' "${status}" | sed 's/[[:space:]]*$//')"
  [ "${got}" = "${want}" ] || { echo "${status} after the drop reads"; printf '%s\n' "${got}"; echo "not"; printf '%s\n' "${want}"; exit 1; }
  threads=$((threads + 1))
done
docker rm -f "${c}" >/dev/null

dropped="$(posture --user 0)"
default="$(posture)"
printf '%s\n' "${dropped}" | grep -qx 'signer-root-drop enforced' || { echo "posture as root with engineUser does not report the drop: ${dropped}"; exit 1; }
printf '%s\n' "${dropped}" | grep -qx 'source-user-switch enforced' || { echo "after the drop posture does not say the platform-user switch is enforced: ${dropped}"; exit 1; }
[ "$(printf '%s\n' "${dropped}" | grep -v '^signer-root-drop ')" = "${default}" ] || { echo "after the drop posture judges the switch or the sandbox otherwise than the default layout: dropped: ${dropped}; default: ${default}"; exit 1; }

sudo rm -rf "${dir}/state/store" "${dir}/state/registry.jsonl" "${dir}/state/decisions"
if serve platform-user.json --user 0; then echo "the engine started as a platform's user: ${log}"; exit 1; fi
[ "${exited}" = 1 ] || { echo "the refused start exited ${exited}: ${log}"; exit 1; }
# only a dropped signer (euid 65532) reaches this check: at euid 0 the root
# check refuses first, with the message the plain.json case asserts
printf '%s\n' "${log}" | grep -q '^start: platform records: user engine is the signer.s own' || { echo "the platform on the engine user was refused for another reason: ${log}"; exit 1; }
if sudo test -e "${dir}/state/store"; then echo "the refused start made the store"; exit 1; fi
if serve plain.json --user 0; then echo "run as root without engineUser or rootSigner the engine started: ${log}"; exit 1; fi
[ "${exited}" = 1 ] || { echo "the refused start exited ${exited}: ${log}"; exit 1; }
printf '%s\n' "${log}" | grep -q '^start: the signer runs as root, which reads every credentials file' || { echo "root without engineUser was refused for another reason: ${log}"; exit 1; }
echo "image-root-drop: run as root with engineUser the signer dropped to engine on all ${threads} status files read (the process and each thread), CAP_SETUID, CAP_SETGID and CAP_KILL alone; posture after the drop: $(printf '%s' "${dropped}" | tr '\n' ';')"
