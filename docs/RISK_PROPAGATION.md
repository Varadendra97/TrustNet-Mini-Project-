# Risk propagation

The page estimates potential access, not an attack prediction or proof of
compromise. It is a deterministic model over registered identities, registered
device fingerprints, protected assets, and the current read-policy registry.
The backend is the sole source of propagation calculations; the frontend
renders the returned paths and per-hop factors.

## Model contract

The current model version is `risk-propagation-v1`. Its parameters are returned
by `GET /api/network/topology` in the `propagation` object:

| Hop | Permission weight | Decay |
| --- | ---: | ---: |
| User → registered device | 1.0 | 0.8 |
| Device → asset with an allowed read policy | 0.6 | 0.8 |

For each hop, the next contribution is the previous contribution multiplied
by the hop's permission weight and the decay. Thus a source risk of 64 produces
51.2 at its registered device and 24.576 at an asset reached through that
device. Contributions are clamped to 0–100. The API returns every strongest
source-to-asset path, with each hop's weight, decay, factor, and contribution.

An asset's risk is the maximum contribution from any scored source, not a sum.
When multiple valid paths exist for one source and asset, the path with the
largest product of hop factors is returned. Ties are resolved deterministically.
Cycles terminate because each eligible hop factor is at most 0.8, so a cycle
cannot improve the best factor already recorded for a node.

Users are sources with their current fused risk score. A device uses its
owner's current fused user risk as a proxy; it is not independently measured.
A user or device without a recorded finite fused score is listed in
`propagation.unscored_sources`, with a reason, and is excluded rather than
treated as zero. A login records risk against the authenticated account ID so
the identity used by scoring matches the identity used by topology.

Only active, allowed relationship edges are calculation paths. Access-attempt
edges, including denied attempts, never grant reachability. A user needs a
registered device and a permitted read policy to reach a protected asset.
Write permissions and unregistered access paths are outside this model.

## Simulated attack overlay

`POST /api/demo/scenarios/{scenario_id}/replay` returns the synthetic `source_id`.
After a replay, `GET /api/network/topology` returns backend-calculated paths in
`propagation.simulated_overlays`, keyed by that source. Each overlay includes
its paths, source risk, highest-risk asset, and `ordered_edges`. Edge `phase`
and `order`, permission weight, decay, per-hop contribution, and highest-risk
path marker are calculated by the backend; the frontend only renders them.
The shared graph highlights these edges as a clearly labelled simulated overlay
and does not change propagation scores. Stopping or resetting the visualization
clears the highlight. The data-exfiltration replay registers a synthetic device
so its allowed path to a protected asset can be shown when the topology policy
permits it.

## Scope and state

`GET /api/network/topology?include_simulated=false` filters identities, devices,
incidents, and paths with recorded simulated or mixed provenance before
calculating propagation. `include_simulated=true` includes them. The Risk
Propagation page, Overview graph/cards, and sidebar use the same shared scope.
Topology and asset policies are configured records; some seeded asset metadata
is demonstration data.

Topology reads do not seed or mutate records: demo assets and policies are
seeded during backend startup. SQLite uses WAL with an explicit 5-second busy
timeout. Topology and dashboard calculations, replay work, and database-heavy
risk/incident work run outside the async request loop.

`GET /api/risk/{user_id}` only returns the current score and any existing active
incident. To explicitly recompute and run incident handling, use
`POST /api/risk/{user_id}/recompute`; this operation requires `manage_users`.
The Overview keeps its last successful topology visible during refresh failures,
backs off before retrying, and only displays the failure reason after repeated
failures.

Risk tier colours use propagated scores and are descriptive only. An
incident-linked marker means an unresolved open, investigating, or escalated
incident names that identity; it does not prove compromise. The compromised marker requires
explicitly confirmed compromise evidence. Containment is derived from recorded
account restrictions or device quarantine/revocation state, not from a risk
threshold.

The coefficients are explanatory assumptions, not measured probabilities.
The estimate does not change fusion weights or trigger an enforcement tier.
