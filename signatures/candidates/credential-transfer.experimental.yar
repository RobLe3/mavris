rule MAVRIS_Model_Source_Credential_Transfer_Indicators
{
    meta:
        author = "MAVRIS"
        status = "experimental"
        created = "2026-12-13"
        confidence = "medium"
        disposition = "review"
        scope = "model-associated source and configuration"
    strings:
        $credential_1 = "/proc/1/environ" ascii
        $credential_2 = "serviceaccount/token" ascii
        $destination_1 = "huggingface.co/api/models/" ascii
        $destination_2 = "/commit/" ascii
    condition:
        filesize <= 8388608 and
        any of ($credential_*) and
        all of ($destination_*)
}
