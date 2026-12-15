# Sourced by the offline image tools. Keep the lock until the pipeline exits.
[[ -z ${DOCKER_HOST:-} && -z ${DOCKER_CONTEXT:-} ]]
export DOCKER_HOST=unix:///var/run/docker.sock
PYTHONPATH=bench/host python3 -c 'from guard import exclusive; lock=exclusive(); lock.__enter__()'
exec 9</run/lock/sipper-bench.lock
flock -n 9
leftovers=$(docker ps -aq --filter label=sipper.bench.run --filter status=running)
[[ -z $leftovers ]]
awk '/MemAvailable/ {exit ($2 < 3145728)}' /proc/meminfo
