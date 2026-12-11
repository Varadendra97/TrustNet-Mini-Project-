"""Conservative identification of users with recorded simulated influence."""

from models.database import get_db_connection


def simulated_user_ids() -> set[str]:
    connection = get_db_connection()
    try:
        rows = connection.execute(
            """SELECT DISTINCT user_id FROM security_events
               WHERE user_id IS NOT NULL AND (
                 event_category IN ('demo_scenario_step', 'seeded_synthetic_activity', 'simulated_threat')
                 OR request_path LIKE '/api/demo/replay/%'
                 OR CASE WHEN json_valid(event_payload)
                    THEN json_extract(event_payload, '$.synthetic') = 1
                         OR json_extract(event_payload, '$.source') = 'synthetic'
                    ELSE 0 END
               )
               UNION
               SELECT DISTINCT user_id FROM incidents
               WHERE user_id IS NOT NULL AND
                 (replay_id IS NOT NULL OR lower(evidence) LIKE '%simulated threat:%')
               UNION
               SELECT DISTINCT user_id FROM devices
               WHERE is_synthetic = 1"""
        ).fetchall()
        return {row["user_id"] for row in rows}
    finally:
        connection.close()
