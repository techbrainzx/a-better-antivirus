package classify

import "testing"

// A coding agent's read its trust doesn't cover keeps who it was (the
// engine counts it under that agent: VS Code, final Mac test).
func TestAScopedReadKeepsItsAgent(t *testing.T) {
	v := Verdict{Agent: "VS Code", NoStop: true}
	v.Session.PID = 7955
	out := agentScope(v, "/Users/admin/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper", 7955, Bait{ID: "ssh", Path: "/Users/admin/.ssh/old_id_rsa", Secret: SecretDev})
	if out.Agent != "" || out.AgentScoped != "VS Code" {
		t.Fatalf("agent %q, scoped %q", out.Agent, out.AgentScoped)
	}
}
