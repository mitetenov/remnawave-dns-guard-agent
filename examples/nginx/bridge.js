// Select the bridge-local responder only for the checker's diagnostic datagram.
function classify(s) {
    if (s.variables.dns_guard_checker !== '1') {
        s.done();
        return;
    }
    s.on('upstream', function (data) {
        const prefix = 'DNSGuard-Ingress/1 ';
        if (data.length === 32 && data.subarray(0, prefix.length).toString() === prefix) {
            s.variables.dns_guard_probe = '1';
        }
        s.done();
    });
}

export default {classify};
