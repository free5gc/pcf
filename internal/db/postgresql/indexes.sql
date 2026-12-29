CREATE INDEX IF NOT EXISTS pcf_qos_lookup ON policy_ues_qos_flow
    (lower(doc->>'ueId'), lower(doc->>'snssai'), lower(doc->>'dnn'));
CREATE INDEX IF NOT EXISTS pcf_flow_lookup ON policy_ues_flow_rule
    (lower(doc->>'ueId'), lower(doc->>'snssai'), lower(doc->>'dnn'));
CREATE INDEX IF NOT EXISTS pcf_charging_lookup ON policy_ues_charging_data
    (lower(doc->>'ueId'), lower(doc->>'snssai'), lower(doc->>'dnn'), lower(doc->>'filter'), (doc->>'ratingGroup'));
CREATE INDEX IF NOT EXISTS pcf_charging_owner_group ON policy_ues_charging_data ((doc->'ratingGroup'), lower(doc->>'ueId'));
