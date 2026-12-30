# This fixture has one address per DNS answer, a single link and exact
# microsecond times. Derive candidate IDs and delays from TShark fields.
BEGIN { FS = OFS = "\t" }
function micros(time) { return int(time * 1000000 + 0.5) }
{
    source = $3 != "" ? $3 : $5
    destination = $4 != "" ? $4 : $6
    if ($7 != "" && ($9 != "" || $10 != "")) {
        ++answers
        requester[answers] = destination
        address[answers] = $9 != "" ? $9 : $10
        request[answers] = $7
        reply[answers] = $1
        delay[answers] = micros($8)
        received[answers] = micros($2)
        count = split($11, values, ",")
        ttl[answers] = values[1] + 0
        for (field = 2; field <= count; field++)
            if (values[field] + 0 < ttl[answers]) ttl[answers] = values[field] + 0
    }
    if ($13 == "True" && $14 == "False") {
        for (answer = 1; answer <= answers; answer++) {
            age = micros($2) - received[answer]
            if (source == requester[answer] && destination == address[answer] && age >= 0 && age < ttl[answer] * 1000000)
                print $1, $12, request[answer], reply[answer], ttl[answer], delay[answer], age
        }
    }
}
