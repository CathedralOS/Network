# Included by the private TAP runner. Bind the broker to the exact
# synthetic address and seed two local retained messages before boot.
define start_mqtt
	printf '%s\n' 'topic readwrite fixture/held' 'topic readwrite fixture/command' 'topic readwrite fixture/reply' >streams/topics
	printf '%s\n' "listener 1883 $$peer" 'allow_anonymous true' 'user root' 'persistence false' "acl_file $$PWD/streams/topics" \
	    'max_packet_size 8192' 'max_connections 6' 'log_dest stderr' 'log_type all' >streams/mosquitto.conf
	mqtt_client() {
	    LD_LIBRARY_PATH="$${MQTT_LIB:-$${LD_LIBRARY_PATH:-}}" "$$@"
	}
	LD_LIBRARY_PATH="$${MQTT_LIB:-$${LD_LIBRARY_PATH:-}}" timeout 125 "$$MOSQUITTO" -c streams/mosquitto.conf </dev/null >streams/broker.log 2>&1 &
	peers+=($$!)
	for attempt in {1..50}; do
	    if ss -Htnl 'sport = :1883' | grep -q 1883; then break; fi
	    sleep .1
	done
	ss -Htnl 'sport = :1883' | grep -q 1883
	mqtt=(-V mqttv5 -h "$$peer" -p 1883 -q 2)
	head -c 6144 /dev/zero >streams/large
	printf 'command\000%.0s' {1..32} >streams/command
	{ printf '\277'; head -c 254 /dev/zero; printf '\357'; } >streams/expected
	mqtt_client timeout 10 "$$MQTT_PUB" "$${mqtt[@]}" -i fixture-held -r -t fixture/held -f streams/large
	mqtt_client timeout 10 "$$MQTT_PUB" "$${mqtt[@]}" -i fixture-command -r -t fixture/command -f streams/command
	LD_LIBRARY_PATH="$${MQTT_LIB:-$${LD_LIBRARY_PATH:-}}" timeout 100 "$$MQTT_SUB" "$${mqtt[@]}" -i fixture-observer -t fixture/reply \
	    -C 1 -N </dev/null >streams/reply 2>streams/observer.log &
	subscriber=$$!
	peers+=($$subscriber)
	for attempt in {1..50}; do
	    if grep -q 'Sending SUBACK to fixture-observer' streams/broker.log; then break; fi
	    sleep .1
	done
	grep -q 'Sending SUBACK to fixture-observer' streams/broker.log
endef
