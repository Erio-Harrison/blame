# shellcheck shell=bash
# Section 7 of ../requests_acceptance.sh, which sources it.
echo
echo "[7] no residue after SIGKILL"
before=$(bpf_prog_ids)
maps_before=$(bpf_map_ids)
sudo -n "$BIN" >"$WORK/kill.log" 2>&1 &
AGENT_JOB=$!
for _ in $(seq 100); do
    grep -q 'blame: attached' "$WORK/kill.log" 2>/dev/null && break
    sleep 0.1
done
[[ "$(bpf_prog_ids)" != "$before" ]] \
    && ok "programs are loaded while the agent runs" \
    || bad "no new programs appeared while the agent was running"
for pid in $(live_agents); do sudo -n kill -KILL "$pid" 2>/dev/null; done
wait "$AGENT_JOB" 2>/dev/null
AGENT_JOB=""
sleep 0.5   # let the kernel reclaim the fds the dead process held
leaked=$(comm -13 <(echo "$before") <(bpf_prog_ids) | grep -c .)
(( leaked == 0 )) && ok "no orphaned programs" || bad "$leaked program(s) survived SIGKILL"
leaked=$(comm -13 <(echo "$maps_before") <(bpf_map_ids) | grep -c .)
(( leaked == 0 )) && ok "no orphaned maps" || bad "$leaked map(s) survived SIGKILL"
