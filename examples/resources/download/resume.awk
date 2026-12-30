# Serial evidence for the guest checkpoint, expiration and new grant.
# Both the provider and the worker have to observe distinct generations.
/^Network retired prefix / {
    if ($4<=0 || $5<$4 || $6==0 || $7!=first_write || $8!=first_read) bad=1
    previous=$6
    retired++
}
/^Network rejected stale socket / {
    if (!retired || $5==0 || $7<=$5) bad=1
    stale++
}
/^Network refused stale CHECK and CLOSE / {
    if (!retired || $7!=previous || $8==0 || $8==previous) bad=1
    denied++
}
/^Network resumed account / {
    if ($4!=sent-first_write || $5!=received-first_read || $6!=asset || $7!=(mode=="ranges" ? 0 : 1) ||
        $8!=0 || $9!=(mode=="ranges" ? 2 : 1)) bad=1
    account++
}
END {exit bad || retired!=1 || stale!=1 || denied!=1 || account!=1}
