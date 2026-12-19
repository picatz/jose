# Interoperability fixtures

`classical.json` contains the 11 supported suites from
[Appendix A of draft-ietf-jose-hpke-encrypt-22](https://www.ietf.org/archive/id/draft-ietf-jose-hpke-encrypt-22.html#appendix-A).
The [unfolded examples](https://github.com/ietf-wg-jose/draft-ietf-jose-hpke-encrypt/blob/main/examples/jose-vectors.json)
were checked against the published text. X448 is unavailable in Go.
Revision 22 removed HPKE-4-KE and HPKE-6-KE.

These are published test keys. Never use them outside tests.

`pq.json` contains all ten suites from
[Appendix A of draft-ietf-jose-hpke-pq-pqt-02](https://www.ietf.org/archive/id/draft-ietf-jose-hpke-pq-pqt-02.html#appendix-A).
The [unfolded examples](https://github.com/panva/draft-jose-hpke-pq-pqt/blob/main/examples/jose-vectors.json)
were checked against the published text.
