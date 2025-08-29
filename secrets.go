// secrets — OS keychain backed CLI (Windows / Linux / macOS)
//
// Backend:
//   • Windows: Windows Credential Manager
//   • Linux:   Secret Service (libsecret/gnome-keyring via D-Bus)
//   • macOS:   Apple Keychain (Keychain Access)
//
// Build:
//   go mod init secrets
//   go get github.com/zalando/go-keyring@latest
//   go build -trimpath -ldflags "-s -w" -o secrets # macOS/Linux/Windows
//
// Usage:
//   ./secrets init                   # ensure index exists
//   ./secrets add <name> [-note]     # add/update (reads secret from STDIN if piped, else prompts)
//   ./secrets get <name> [-raw]      # print secret value
//   ./secrets list                   # list stored names
//   ./secrets rm <name>              # remove an entry
//   ./secrets info                   # backend info
//
// Notes:
// - Secrets are stored per-name in the OS keychain under the service "Secrets".
// - We maintain an "index" entry in the keychain to list names (APIs don't enumerate items portably).
// - No local vault file; encryption and access control are handled by the OS keychain.

package main

import (
    "bufio"
    "encoding/json"
    "errors"
    "flag"
    "fmt"
    "io"
    "os"
    "runtime"
    "sort"
    "strings"
    "time"

    keyring "github.com/zalando/go-keyring"
)

const (
    serviceName = "Secrets"
    indexKey    = "__index__"
)

type entry struct {
    Value   string    `json:"value"`
    Note    string    `json:"note,omitempty"`
    Created time.Time `json:"created"`
    Updated time.Time `json:"updated"`
}

type index struct {
    Names []string `json:"names"`
}

func main() {
    if len(os.Args) < 2 {
        usage()
        return
    }

    switch os.Args[1] {
    case "init":
        must(ensureIndex())
        fmt.Println("initialized (index present)")
    case "add":
        fs := flag.NewFlagSet("add", flag.ExitOnError)
        note := fs.String("note", "", "optional note/description")
        must(fs.Parse(os.Args[2:]))
        if fs.NArg() < 1 {
            fatalf("usage: %s add <name> [-note]", os.Args[0])
        }
        name := fs.Arg(0)
        secret := promptSecret()
        now := time.Now().UTC()
        // read existing to keep Created timestamp if present
        e, _ := readEntry(name)
        if e.Created.IsZero() {
            e.Created = now
        }
        e.Value = secret
        e.Note = *note
        e.Updated = now
        must(writeEntry(name, e))
        // update index
        idx, err := loadIndex()
        if err != nil {
            fatalf("index load: %v", err)
        }
        if !contains(idx.Names, name) {
            idx.Names = append(idx.Names, name)
            sort.Strings(idx.Names)
            must(saveIndex(idx))
        }
        fmt.Printf("saved entry: %s\n", name)
    case "get":
        fs := flag.NewFlagSet("get", flag.ExitOnError)
        raw := fs.Bool("raw", false, "print value only (no trailing newline suppression)")
        must(fs.Parse(os.Args[2:]))
        if fs.NArg() < 1 {
            fatalf("usage: %s get <name> [-raw]", os.Args[0])
        }
        name := fs.Arg(0)
        e, err := readEntry(name)
        if err != nil {
            fatalf("get: %v", err)
        }
        if *raw {
            fmt.Print(e.Value)
        } else {
            fmt.Println(e.Value)
        }
    case "list":
        idx, err := loadIndex()
        if err != nil {
            fatalf("index load: %v", err)
        }
        for _, n := range idx.Names {
            fmt.Println(n)
        }
    case "rm":
        if len(os.Args) < 3 {
            fatalf("usage: %s rm <name>", os.Args[0])
        }
        name := os.Args[2]
        if err := keyring.Delete(serviceName, name); err != nil {
            fatalf("delete: %v", err)
        }
        idx, err := loadIndex()
        if err == nil {
            idx.Names = remove(idx.Names, name)
            must(saveIndex(idx))
        }
        fmt.Printf("removed entry: %s\n", name)
    case "info":
        fmt.Printf("backend: %s (service=%s)\n", backendName(), serviceName)
    default:
        usage()
    }
}

func usage() {
    fmt.Fprintf(os.Stderr, `secrets - OS keychain backed CLI

Commands:
  init                   ensure index exists
  add <name> [-note]     add or update a secret
  get <name> [-raw]      retrieve a secret
  list                   list names
  rm <name>              remove an entry
  info                   show backend info
`)
}

// --- Keyring helpers ---
func ensureIndex() error {
    if _, err := keyring.Get(serviceName, indexKey); err == nil {
        return nil
    }
    return saveIndex(index{Names: []string{}})
}

func loadIndex() (index, error) {
    s, err := keyring.Get(serviceName, indexKey)
    if err != nil {
        return index{}, err
    }
    var idx index
    if err := json.Unmarshal([]byte(s), &idx); err != nil {
        return index{}, err
    }
    sort.Strings(idx.Names)
    return idx, nil
}

func saveIndex(idx index) error {
    b, _ := json.Marshal(idx)
    return keyring.Set(serviceName, indexKey, string(b))
}

func writeEntry(name string, e entry) error {
    b, _ := json.Marshal(e)
    return keyring.Set(serviceName, name, string(b))
}

func readEntry(name string) (entry, error) {
    s, err := keyring.Get(serviceName, name)
    if err != nil {
        return entry{}, errors.New("no such entry: " + name)
    }
    var e entry
    if err := json.Unmarshal([]byte(s), &e); err != nil {
        return entry{}, err
    }
    return e, nil
}

func backendName() string {
    switch runtime.GOOS {
    case "windows":
        return "Windows Credential Manager"
    case "linux":
        return "Secret Service (libsecret)"
    case "darwin":
        return "Apple Keychain"
    default:
        return runtime.GOOS
    }
}

// --- utils ---
func promptSecret() string {
    // If data is piped, read from STDIN; else prompt in clear (shell history-safe if not typed after command)
    fi, _ := os.Stdin.Stat()
    if (fi.Mode() & os.ModeCharDevice) == 0 {
        // piped
        b, _ := io.ReadAll(io.LimitReader(os.Stdin, 1<<20)) // 1MB cap
        return strings.TrimRight(string(b), "\n")
    }
    fmt.Fprint(os.Stderr, "Secret value: ")
    r := bufio.NewReader(os.Stdin)
    s, _ := r.ReadString('\n')
    return strings.TrimRight(s, "\n")
}

func contains(a []string, x string) bool {
    for _, s := range a {
        if s == x {
            return true
        }
    }
    return false
}

func remove(a []string, x string) []string {
    out := a[:0]
    for _, s := range a {
        if s != x {
            out = append(out, s)
        }
    }
    return out
}

func must(err error) {
    if err != nil {
        fatalf("%v", err)
    }
}

func fatalf(f string, a ...any) {
    fmt.Fprintf(os.Stderr, f+"\n", a...)
    os.Exit(1)
}
