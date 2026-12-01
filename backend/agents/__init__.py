"""
Multi-agent red-team layer (add-on to the deterministic engine).

Principle - detectors decide, agents assist:
  * planner     picks which library tests to run
  * attacker    generates new variants of tests the target blocked
  * judge       flags fuzzy responses no detector caught (opinion only, needs human review)
  * remediation writes explanations / mitigations from stored evidence
Agents never mark a test passed or failed, never change a detector result, never set a
final severity and never review a finding. AGENTS_ENABLED=false turns the layer off.
"""
