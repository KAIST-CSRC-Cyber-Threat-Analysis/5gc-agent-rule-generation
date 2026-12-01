# Data

The collected traffic is not included in this repository.

The scoring scripts expect the following layout under this folder (or under the
directory named by the `DATA_DIR` environment variable):

```
ATK-<IFACE>-<nn>/train_attack.jsonl    attack requests, training part
ATK-<IFACE>-<nn>/test_attack.jsonl     attack requests, evaluation part
_normal/*.train.jsonl                  normal requests, training part
_normal/*.test.jsonl                   normal requests, evaluation part
```

One line is one service-based interface request in JSON. The fields are described in
`../prompts/schema.md`. Attack files carry a `label` (`attack_root` for a request the
attacker sent, `attack_derived` for a follow-up request made by the proxy) and a
`root_id` from which the attack type of the request is read. Only `attack_root`
requests are scored.

The evaluation part used in the paper holds 1,879 requests on the ten interfaces:
1,572 normal requests and 307 attack requests, which form 50 attack attempts
(ten interfaces times five attack types).
