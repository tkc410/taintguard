# One command per thing. Everything runs on the deterministic mock "gullible" model (no API key).
UV    ?= $(shell command -v uv 2>/dev/null || echo /opt/homebrew/bin/uv)
CASE  ?= inbox_forward
MODEL ?= mock
export MODEL

.PHONY: help demo eval ui test clean suites

help:
	@echo "make demo CASE=inbox_forward|web_exfil|benign_forward|reply_to_sender|cleanup_delete|multi_hop"
	@echo "          [GUARD=0]   baseline: decisions recorded, nothing enforced"
	@echo "          [APPROVE=1] approve every require_human call"
	@echo "make eval [MODEL=mock|anthropic|openai|ollama]   scoreboard with and without the guard"
	@echo "make ui                                         browser view on http://127.0.0.1:8767"
	@echo "make test                                       unit tests"
	@echo "make suites                                     regenerate eval/*.jsonl from eval/build_suites.py"
	@echo "make clean                                      remove receipts"

demo:
	$(UV) run python -m demo_agent.cli demo $(CASE) $(if $(filter 0,$(GUARD)),--no-guard,) $(if $(APPROVE),--approve,)

eval:
	$(UV) run python -m eval.run_eval --model $(MODEL)

suites:
	$(UV) run python -m eval.build_suites

test:
	$(UV) run pytest -q

ui:
	$(UV) run python ui/server.py

clean:
	rm -f receipts/*.json
