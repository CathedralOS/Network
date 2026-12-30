# Project protoc text into the same columns as the JSON consumer.
BEGIN { OFS="\t" }
/^references \{/ { reference=1; delete fields; next }
reference && /^  [[:alnum:]_]+: / {
    sub(/:$/, "", $1)
    fields[$1]=$2
    next
}
reference && /^}/ {
    reference=0
    reason=tolower(fields["reason"])
    if (reason=="ttl_expired") reason="expired"
    transaction=fields["transaction"]==2 ? "matched" : fields["transaction"]==4 ? "unmatched" : "unexpected"
    print fields["first"],reason,transaction,fields["query_packet"],fields["reply_packet"],fields["qtype"],fields["aliases"],fields["ttl_seconds"],fields["resolution"],fields["has_delay"],fields["dns_delay_ticks"],fields["comparable"],fields["reply_to_syn_ticks"]
}
