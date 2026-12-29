package rule

import (
	"encoding/json"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/evilsocket/opensnitch/daemon/conman"
	"github.com/evilsocket/opensnitch/daemon/netstat"
)

func userNameTestUser(t *testing.T) (*user.User, int) {
	t.Helper()
	u, err := user.Lookup("nobody")
	if err != nil {
		u, err = user.Current()
		if err != nil {
			t.Skipf("cannot resolve a user to test user.name: %v", err)
		}
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		t.Skipf("user %q has non-numeric uid %q", u.Username, u.Uid)
	}
	return u, uid
}

func userNameTestConn(uid int) *conman.Connection {
	return &conman.Connection{
		Entry: &netstat.Entry{UserId: uid},
	}
}

func TestUserNameCompileKeepsUserName(t *testing.T) {
	u, uid := userNameTestUser(t)

	op, err := NewOperator(Simple, false, OpUserName, u.Username, nil)
	if err != nil {
		t.Fatalf("NewOperator: %v", err)
	}
	if err := op.Compile(); err != nil {
		t.Fatalf("Compile: %v", err)
	}
	if op.Data != u.Username {
		t.Fatalf("Compile() changed Data to %q, want %q", op.Data, u.Username)
	}
	if !op.Match(userNameTestConn(uid), false) {
		t.Fatalf("user.name rule for %q did not match uid %d", u.Username, uid)
	}
	if op.Match(userNameTestConn(uid+1), false) {
		t.Fatalf("user.name rule for %q matched unrelated uid %d", u.Username, uid+1)
	}
}

func TestUserNameRuleSurvivesSaveAndReload(t *testing.T) {
	u, uid := userNameTestUser(t)
	dir := t.TempDir()

	loader, err := NewLoader(false)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	loader.Path = dir

	op, err := NewOperator(Simple, false, OpUserName, u.Username, nil)
	if err != nil {
		t.Fatalf("NewOperator: %v", err)
	}
	r := Create("user-name-rule", "", true, false, false, Deny, Always, op)
	if err := loader.Replace(r, true); err != nil {
		t.Fatalf("Replace: %v", err)
	}

	raw, err := os.ReadFile(filepath.Join(dir, "user-name-rule.json"))
	if err != nil {
		t.Fatalf("read saved rule: %v", err)
	}
	var saved struct {
		Operator struct {
			Data string `json:"data"`
		} `json:"operator"`
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatalf("unmarshal saved rule: %v", err)
	}
	if saved.Operator.Data != u.Username {
		t.Fatalf("saved operator data is %q, want %q", saved.Operator.Data, u.Username)
	}

	reloaded, err := NewLoader(false)
	if err != nil {
		t.Fatalf("NewLoader: %v", err)
	}
	reloaded.Path = dir
	if err := reloaded.Load(dir); err != nil {
		t.Fatalf("Load: %v", err)
	}
	if reloaded.NumRules() != 1 {
		t.Fatalf("loaded %d rules from disk, want 1", reloaded.NumRules())
	}
	got := reloaded.GetAll()["user-name-rule"]
	if got == nil {
		t.Fatal("user-name-rule was not loaded from disk")
	}
	if !got.Match(userNameTestConn(uid), false) {
		t.Fatalf("reloaded user.name rule for %q did not match uid %d", u.Username, uid)
	}
}
