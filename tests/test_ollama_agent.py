import unittest

from sentix.agent import Alert, OllamaAgent, parse_ollama_proposal

ALERT = Alert("a1", "203.0.113.5", "brute_force", "high", "50 failed logins")


def reply(args, name="propose_action"):
    return {"message": {"role": "assistant", "content": "",
                        "tool_calls": [{"function": {"name": name, "arguments": args}}]}}


class OllamaParseTests(unittest.TestCase):
    def test_valid_dict_args(self):
        p = parse_ollama_proposal(reply({"action": "block_ip", "ip": "203.0.113.5", "rationale": "x"}))
        self.assertEqual((p.action, p.ip), ("block_ip", "203.0.113.5"))

    def test_json_string_args(self):
        p = parse_ollama_proposal(reply('{"action":"no_action","rationale":"fine"}'))
        self.assertEqual(p.action, "no_action")

    def test_garbage_string_args(self):
        self.assertIsNone(parse_ollama_proposal(reply("not json")))

    def test_wrong_tool_or_no_calls_or_bad_shape(self):
        self.assertIsNone(parse_ollama_proposal(reply({"action": "block_ip"}, name="other")))
        self.assertIsNone(parse_ollama_proposal({"message": {"content": "text only"}}))
        self.assertIsNone(parse_ollama_proposal({}))
        self.assertIsNone(parse_ollama_proposal(None))

    def test_invalid_action_rejected_by_validation(self):
        self.assertIsNone(parse_ollama_proposal(reply({"action": "rm_rf", "ip": "1.1.1.1", "rationale": "x"})))


class OllamaAgentTests(unittest.TestCase):
    def test_request_shape(self):
        seen = {}

        def post(url, payload, timeout):
            seen.update(url=url, payload=payload)
            return reply({"action": "no_action", "rationale": "ok"})

        agent = OllamaAgent(model="m", host="http://localhost:11434/", post=post)
        self.assertEqual(agent.propose(ALERT).action, "no_action")
        self.assertEqual(seen["url"], "http://localhost:11434/api/chat")
        self.assertEqual(seen["payload"]["model"], "m")
        self.assertFalse(seen["payload"]["stream"])
        self.assertEqual(seen["payload"]["options"]["temperature"], 0)
        self.assertIn("<untrusted_log>", seen["payload"]["messages"][1]["content"])
        self.assertEqual(seen["payload"]["tools"][0]["function"]["name"], "propose_action")


if __name__ == "__main__":
    unittest.main()
