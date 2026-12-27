section: Fixed
* Require human approval in `AgentPolicyGate` for every `ActionRisk` at or above `ExternalMutation` after a Cedar `Permit`. A `DestructiveOrPrivilege` override no longer bypasses the `RequireApproval` verdict that `specs/sandbox.md` Section 4 item 6 requires.
