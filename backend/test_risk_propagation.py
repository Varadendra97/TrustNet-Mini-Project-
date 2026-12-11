import unittest

from models.network_topology import calculate_risk_propagation, filter_topology_scope


def node(node_id, node_type, source_risk=None, synthetic=False):
    return {
        "id": node_id,
        "type": node_type,
        "sourceRisk": source_risk,
        "is_synthetic": synthetic,
    }


def edge(source, target, **extra):
    return {"from": source, "to": target, "active": True, **extra}


class RiskPropagationTests(unittest.TestCase):
    def test_hand_calculated_hops_and_asset_uses_maximum_path(self):
        nodes = [
            node("user:one", "user", 100),
            node("device:one", "device", 100),
            node("user:two", "user", 50),
            node("device:two", "device", 50),
            node("asset:database", "database"),
        ]
        result = calculate_risk_propagation(nodes, [
            edge("user:one", "device:one"),
            edge("device:one", "asset:database"),
            edge("user:two", "device:two"),
            edge("device:two", "asset:database"),
        ])

        user_path = next(path for path in result["paths"] if path["source_id"] == "user:one")
        self.assertEqual(user_path["hops"][0]["contribution"], 80.0)
        self.assertAlmostEqual(user_path["hops"][1]["contribution"], 38.4)
        self.assertEqual(user_path["hops"][0]["weight"], 1.0)
        self.assertEqual(user_path["hops"][1]["weight"], 0.6)
        self.assertEqual(result["asset_risks"]["asset:database"]["contribution"], 48.0)
        self.assertEqual(result["asset_risks"]["asset:database"]["source_id"], "device:one")
        self.assertNotEqual(result["asset_risks"]["asset:database"]["contribution"], 72.0)

    def test_cycles_terminate_with_best_path(self):
        nodes = [
            node("user:one", "user", 100),
            node("device:one", "device", 100),
            node("device:two", "device", 100),
            node("asset:database", "database"),
        ]
        result = calculate_risk_propagation(nodes, [
            edge("user:one", "device:one"),
            edge("device:one", "device:two"),
            edge("device:two", "device:one"),
            edge("device:one", "asset:database"),
        ])

        path = next(path for path in result["paths"] if path["source_id"] == "user:one")
        self.assertEqual(len(path["hops"]), 2)
        self.assertAlmostEqual(path["contribution"], 38.4)

    def test_unscored_sources_are_excluded_and_explained(self):
        result = calculate_risk_propagation(
            [node("user:unknown", "user"), node("device:unknown", "device"), node("asset:db", "database")],
            [edge("user:unknown", "device:unknown"), edge("device:unknown", "asset:db")],
        )

        self.assertEqual(result["paths"], [])
        self.assertEqual([item["source_id"] for item in result["unscored_sources"]], ["device:unknown", "user:unknown"])
        self.assertTrue(all(item["reason"] for item in result["unscored_sources"]))

    def test_denied_and_attempt_edges_are_not_paths(self):
        result = calculate_risk_propagation(
            [node("device:one", "device", 100), node("asset:db", "database")],
            [
                edge("device:one", "asset:db", allowed=False),
                edge("device:one", "asset:db", accessAttempt=True, allowed=True),
            ],
        )

        self.assertEqual(result["paths"], [])
        self.assertEqual(result["asset_risks"], {})

    def test_scores_are_clamped_and_more_access_cannot_lower_risk(self):
        nodes = [
            node("device:one", "device", 150),
            node("device:two", "device", -20),
            node("asset:db", "database"),
        ]
        one_path = calculate_risk_propagation(nodes, [edge("device:one", "asset:db")])
        more_access = calculate_risk_propagation(nodes, [
            edge("device:one", "asset:db"),
            edge("device:two", "asset:db"),
        ])

        self.assertEqual(one_path["paths"][0]["source_risk"], 100)
        self.assertEqual(one_path["asset_risks"]["asset:db"]["contribution"], 48.0)
        self.assertGreaterEqual(
            more_access["asset_risks"]["asset:db"]["contribution"],
            one_path["asset_risks"]["asset:db"]["contribution"],
        )
        self.assertTrue(all(0 <= score <= 100 for score in more_access["node_risks"].values()))

    def test_same_input_is_deterministic(self):
        nodes = [node("device:b", "device", 65), node("asset:z", "database")]
        edges = [edge("device:b", "asset:z")]

        self.assertEqual(calculate_risk_propagation(nodes, edges), calculate_risk_propagation(nodes, edges))

    def test_simulated_overlay_uses_backend_path_hops_and_finishes_at_highest_risk_asset(self):
        nodes = [
            node("user:demo", "user", 100, synthetic=True),
            node("device:demo", "device", 100, synthetic=True),
            node("asset:directory", "database"),
            node("asset:finance", "database"),
        ]
        result = calculate_risk_propagation(nodes, [
            edge("user:demo", "device:demo"),
            edge("device:demo", "asset:directory"),
            edge("device:demo", "asset:finance"),
        ])

        overlay = result["simulated_overlays"][0]
        self.assertEqual(overlay["source_id"], "user:demo")
        self.assertEqual(overlay["highest_risk_asset_id"], "asset:directory")
        self.assertEqual(
            [(item["from"], item["to"], item["phase"]) for item in overlay["ordered_edges"]],
            [
                ("user:demo", "device:demo", 1),
                ("device:demo", "asset:finance", 2),
                ("device:demo", "asset:directory", 2),
            ],
        )
        self.assertEqual(overlay["ordered_edges"][-1]["asset_id"], "asset:directory")
        self.assertTrue(overlay["ordered_edges"][-1]["is_highest_risk_path"])
        self.assertEqual(
            [edge["contribution"] for edge in overlay["ordered_edges"]],
            [80.0, 38.4, 38.4],
        )

    def test_live_scope_excludes_simulated_users_devices_and_incidents(self):
        users = [{"id": "sumukh"}, {"id": "demo-stolen_credentials"}]
        devices = [
            {"user_id": "sumukh", "is_synthetic": False},
            {"user_id": "sumukh", "is_synthetic": True},
            {"user_id": "demo-stolen_credentials", "is_synthetic": False},
        ]
        incidents = [
            {"user_id": "sumukh", "replay_id": None},
            {"user_id": "demo-stolen_credentials", "replay_id": "replay-1"},
        ]

        live = filter_topology_scope(users, devices, incidents, {"demo-stolen_credentials"}, False)
        included = filter_topology_scope(users, devices, incidents, {"demo-stolen_credentials"}, True)

        self.assertEqual([item["id"] for item in live[0]], ["sumukh"])
        self.assertEqual(len(live[1]), 1)
        self.assertEqual(len(live[2]), 1)
        self.assertEqual(len(included[0]), 2)
        self.assertEqual(len(included[1]), 3)
        self.assertEqual(len(included[2]), 2)


if __name__ == "__main__":
    unittest.main()
