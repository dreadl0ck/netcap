package packet

import "testing"

func TestCausalDeviceIdentityDoesNotBackfill(t *testing.T) {
	resetCausalDevices()
	t.Cleanup(resetCausalDevices)
	const scope = "if:0"
	mac, ip := "02:00:00:00:00:01", "10.0.0.1"
	addCausalFact(causalFact{ordinal: 50, kind: "name", mac: mac, hostname: "sensor-a"})
	addCausalFact(causalFact{ordinal: 60, kind: "arp", mac: "02:00:00:00:00:09", ip: "10.9.9.9"})

	early := resolveCausalDevice(scope, mac, ip, 49)
	late := resolveCausalDevice(scope, mac, ip, 50)
	if early != CausalDeviceID(scope, mac, ip, "") || late != CausalDeviceID(scope, mac, ip, "sensor-a") || early == late {
		t.Fatalf("hostname binding leaked or failed: early %s late %s", early, late)
	}
	beforeARP := resolveCausalDevice(scope, "", "10.9.9.9", 50)
	afterARP := resolveCausalDevice(scope, "", "10.9.9.9", 60)
	if beforeARP != CausalDeviceID(scope, "", "10.9.9.9", "") || afterARP != CausalDeviceID(scope, "02:00:00:00:00:09", "10.9.9.9", "") {
		t.Fatalf("ARP binding was not causal: before %s after %s", beforeARP, afterARP)
	}
}
