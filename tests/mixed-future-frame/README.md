# mixed-future-frame

Pins the pending path of a mixed rule whose targeted frame does not
exist yet when the regular part matches: sid 1 pairs `smtp.mail_from`
with `frame:smtp.data` content from the body. At the visit that
completes the MAIL FROM keyword the transaction has no `data` frame:
an empty or not yet created frame container is not evidence that no
targeted frame will appear, so while the transaction is open the rule
must stay revisited.

Expected: one alert, on the visit that carries the DATA body.

Regenerate: python3 gen.py.
