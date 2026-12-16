package baits

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A careful stealer compares a fake Firefox's two password files and the
// database's own make-up with what Firefox writes: the fake logins.db has
// Mozilla's tables, indexes and stored SQL exactly as SQLite stores them
// from Mozilla's statements (application-services
// components/logins/src/schema.rs), the same logins as the logins.json
// beside it (one planted again from the persona too), times whose
// milliseconds differ, and version 4 GUIDs.
func TestFakeFirefoxLoginsLookReal(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		if py, err = exec.LookPath("python"); err != nil {
			t.Skip("no python to check the databases with")
		}
	}
	if out, err := exec.Command(py, "-c", "import sqlite3; print('aba-python-ok')").CombinedOutput(); err != nil || !strings.Contains(string(out), "aba-python-ok") {
		t.Skipf("no python with sqlite3: %v %s", err, out)
	}
	dir := t.TempDir()
	for i := 0; i < 4; i++ {
		g := NewGen()
		d := filepath.Join(dir, string(rune('a'+i)))
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "logins.json"), genFirefoxLogins(g), 0o644)
		os.WriteFile(filepath.Join(d, "logins.db"), genFirefoxLoginsDB(g), 0o644)
		os.WriteFile(filepath.Join(d, "again.db"), genFirefoxLoginsDB(GenFromPersona(g.Persona())), 0o644)
	}
	script := `
import sqlite3, json, sys, os, re
COMMON_SQL = """
    id                                          INTEGER PRIMARY KEY AUTOINCREMENT,
    origin                                      TEXT NOT NULL,
    -- Exactly one of httpRealm or formActionOrigin should be set
    httpRealm                                   TEXT,
    formActionOrigin                            TEXT,
    usernameField                               TEXT,
    passwordField                               TEXT,
    timesUsed                                   INTEGER NOT NULL DEFAULT 0,
    timeCreated                                 INTEGER NOT NULL,
    timeLastUsed                                INTEGER,
    timePasswordChanged                         INTEGER NOT NULL,
    timeLastBreachAlertDismissed                INTEGER,
    secFields                                   TEXT,
    guid                                        TEXT NOT NULL UNIQUE
"""
L = """CREATE TABLE IF NOT EXISTS loginsL (
            {common_sql},

            -- Milliseconds, or NULL if never modified locally.
            local_modified INTEGER,

            is_deleted     TINYINT NOT NULL DEFAULT 0,
            sync_status    TINYINT NOT NULL DEFAULT 0
        )""".replace("{common_sql}", COMMON_SQL)
M = """CREATE TABLE IF NOT EXISTS loginsM (
            {common_sql},
            -- Milliseconds (a sync15::ServerTimestamp multiplied by
            -- 1000 and truncated)
            server_modified INTEGER NOT NULL,
            is_overridden   TINYINT NOT NULL DEFAULT 0,
            -- fields on incoming records we don't know about and roundtrip.
            -- a serde_json::Value::Object as an encrypted string.
            enc_unknown_fields   TEXT
        )""".replace("{common_sql}", COMMON_SQL)
stmts = [L, M,
"""
    CREATE INDEX IF NOT EXISTS idx_loginsM_is_overridden_origin
    ON loginsM (is_overridden, origin)
""",
"""
    CREATE INDEX IF NOT EXISTS idx_loginsL_is_deleted_origin
    ON loginsL (is_deleted, origin)
""",
"""
    CREATE TABLE IF NOT EXISTS loginsSyncMeta (
        key TEXT PRIMARY KEY,
        value NOT NULL
    )
""",
"""
    CREATE TABLE IF NOT EXISTS breachesL (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        encryptedPassword TEXT
    )
""", "PRAGMA user_version = 5"]

ref = sqlite3.connect(":memory:")
for s in stmts:
    ref.execute(s)
want = ref.execute("SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master").fetchall()
bad = 0
def fail(*a):
    global bad
    bad += 1
    print("BAD", *a)
ms = set()
changed = 0
for d in sorted(os.listdir(sys.argv[1])):
    d = os.path.join(sys.argv[1], d)
    js = json.load(open(os.path.join(d, "logins.json")))
    fromjson = sorted((l["hostname"], l["guid"], l["timeCreated"], l["timeLastUsed"], l["timePasswordChanged"], l["timesUsed"], l["usernameField"], l["passwordField"], l["formSubmitURL"]) for l in js["logins"])
    if js["nextId"] != len(js["logins"]) + 1:
        fail(d, "nextId", js["nextId"])
    for name in ("logins.db", "again.db"):
        con = sqlite3.connect("file:" + os.path.join(d, name) + "?mode=ro", uri=True)
        if con.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            fail(d, name, "integrity", con.execute("PRAGMA integrity_check").fetchall())
        if con.execute("PRAGMA user_version").fetchone()[0] != 5:
            fail(d, name, "user_version")
        got = con.execute("SELECT type, name, tbl_name, rootpage, sql FROM sqlite_master").fetchall()
        if got != want:
            fail(d, name, "schema differs from Mozilla's:", [g[:4] for g in got])
        rows = sorted(con.execute("SELECT origin, guid, timeCreated, timeLastUsed, timePasswordChanged, timesUsed, usernameField, passwordField, formActionOrigin FROM loginsL").fetchall())
        if rows != fromjson:
            fail(d, name, "logins differ from logins.json", rows[:1], fromjson[:1])
        for r in con.execute("SELECT guid, timeCreated, timeLastUsed, timePasswordChanged, local_modified FROM loginsL"):
            if not re.fullmatch(r"\{[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\}", r[0]):
                fail(d, name, "guid", r[0])
            ms.update(x % 1000 for x in r[1:])
            changed += r[1] != r[3]
        if con.execute("SELECT count(*) FROM loginsL INDEXED BY idx_loginsL_is_deleted_origin WHERE is_deleted = 0").fetchone()[0] != len(rows):
            fail(d, name, "index")
if len(ms) < 10:
    fail("times end in the same milliseconds:", sorted(ms))
if changed == 0:
    fail("every password unchanged since saved")
print("checked", len(os.listdir(sys.argv[1])), "fake profiles")
sys.exit(1 if bad else 0)
`
	out, err := exec.Command(py, "-c", script, dir).CombinedOutput()
	t.Logf("\n%s", out)
	if err != nil {
		t.Fatalf("the fake Firefox logins give themselves away: %v", err)
	}
}
