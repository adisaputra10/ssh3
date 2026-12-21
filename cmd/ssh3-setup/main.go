//go:build windows

// Command ssh3-setup memasang ssh3 di Windows tanpa hak admin: menyalin ssh3.exe, menambahkannya
// ke PATH pengguna, mendaftarkan entri "Apps & features" untuk uninstall, dan (opsional) menjalankan
// `ssh3 daemon` saat login. Biner ssh3.exe dibenamkan ke dalam installer ini.
package main

import (
	"embed"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

//go:embed payload
var payload embed.FS

// version diisi saat build (-ldflags "-X main.version=...").
var version = "0.1.0-dev"

const (
	taskName   = "ssh3-daemon"
	uninstKey  = `Software\Microsoft\Windows\CurrentVersion\Uninstall\ssh3`
	envKey     = `Environment`
	exeName    = "ssh3.exe"
	uninstName = "ssh3-uninstall.exe"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "ssh3-setup:", err)
		pause()
		os.Exit(1)
	}
	pause()
}

var silent bool

func pause() {
	if silent || os.Getenv("SSH3_SETUP_NOPAUSE") != "" {
		return
	}
	fmt.Print("\nTekan Enter untuk menutup...")
	var s string
	fmt.Scanln(&s)
}

func run(args []string) error {
	fs := flag.NewFlagSet("ssh3-setup", flag.ContinueOnError)
	dir := fs.String("dir", defaultDir(), "folder pemasangan")
	uninstall := fs.Bool("uninstall", false, "hapus ssh3")
	daemon := fs.String("daemon", "ask", "jalankan `ssh3 daemon` saat login: yes, no, ask")
	noPath := fs.Bool("no-path", false, "jangan ubah PATH")
	fs.BoolVar(&silent, "silent", false, "tanpa pertanyaan")
	fs.BoolVar(&silent, "S", false, "sama dengan --silent")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if exe, _ := os.Executable(); strings.EqualFold(filepath.Base(exe), uninstName) {
		*uninstall = true // dijalankan dari Apps & features
	}
	if *uninstall {
		return doUninstall(*dir)
	}
	return doInstall(*dir, *daemon, *noPath)
}

func defaultDir() string {
	if d := os.Getenv("LOCALAPPDATA"); d != "" {
		return filepath.Join(d, "Programs", "ssh3")
	}
	return `C:\ssh3`
}

func doInstall(dir, daemon string, noPath bool) error {
	bin, err := payload.ReadFile("payload/" + exeName)
	if err != nil {
		return errors.New("installer ini dibuat tanpa ssh3.exe; jalankan installer/build-windows.ps1")
	}
	fmt.Printf("Memasang ssh3 %s ke %s\n", version, dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := replaceFile(filepath.Join(dir, exeName), bin); err != nil {
		return err
	}
	self, err := os.ReadFile(mustExe())
	if err != nil {
		return err
	}
	if err := replaceFile(filepath.Join(dir, uninstName), self); err != nil {
		return err
	}
	if !noPath {
		changed, err := addToPath(dir)
		if err != nil {
			return err
		}
		if changed {
			fmt.Println("PATH pengguna diperbarui (buka terminal baru).")
		}
	}
	if err := writeUninstallEntry(dir); err != nil {
		return err
	}
	switch daemon {
	case "yes":
		err = enableDaemon(dir)
	case "ask":
		if !silent && fileExists(daemonConfig()) && askYes("Config agent/relay ditemukan ("+daemonConfig()+"). Jalankan `ssh3 daemon` otomatis saat login?") {
			err = enableDaemon(dir)
		}
	}
	if err != nil {
		return err
	}
	fmt.Println("Selesai. Coba: ssh3 keygen, lalu ssh3 USER@HOST")
	fmt.Println("Hapus: Settings > Apps > ssh3, atau", filepath.Join(dir, uninstName))
	return nil
}

func doUninstall(dir string) error {
	if k, err := registry.OpenKey(registry.CURRENT_USER, uninstKey, registry.QUERY_VALUE); err == nil {
		if v, _, err := k.GetStringValue("InstallLocation"); err == nil && v != "" {
			dir = v
		}
		k.Close()
	}
	fmt.Println("Menghapus ssh3 dari", dir)
	_ = disableDaemon()
	stopRunning(dir)
	if _, err := removeFromPath(dir); err != nil {
		return err
	}
	_ = registry.DeleteKey(registry.CURRENT_USER, uninstKey)
	_ = os.Remove(filepath.Join(dir, exeName))
	// installer yang sedang berjalan tidak bisa menghapus dirinya: pindahkan lalu hapus saat reboot.
	self := filepath.Join(dir, uninstName)
	if exe := mustExe(); strings.EqualFold(exe, self) {
		tmp := filepath.Join(os.TempDir(), "ssh3-uninstall-old.exe")
		if os.Rename(self, tmp) == nil {
			p, _ := windows.UTF16PtrFromString(tmp)
			_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
		}
	} else {
		_ = os.Remove(self)
	}
	_ = os.Remove(dir) // hanya bila kosong
	fmt.Println("Selesai. Config dan kunci di", configDir(), "tidak dihapus.")
	return nil
}

func mustExe() string { p, _ := os.Executable(); return p }

func configDir() string { return filepath.Join(os.Getenv("APPDATA"), "ssh3") }

func daemonConfig() string { return filepath.Join(configDir(), "daemon.yaml") }

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

func askYes(q string) bool {
	fmt.Print(q + " [y/N] ")
	var s string
	fmt.Scanln(&s)
	return strings.HasPrefix(strings.ToLower(s), "y")
}

// replaceFile menulis berkas; bila ssh3.exe lama sedang berjalan (terkunci), namanya diganti dulu.
func replaceFile(path string, data []byte) error {
	if err := os.WriteFile(path, data, 0o755); err == nil {
		return nil
	}
	old := fmt.Sprintf("%s.old%d", path, os.Getpid())
	if err := os.Rename(path, old); err != nil {
		return fmt.Errorf("tidak bisa mengganti %s (tutup sesi ssh3 yang berjalan): %w", path, err)
	}
	p, _ := windows.UTF16PtrFromString(old)
	_ = windows.MoveFileEx(p, nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
	return os.WriteFile(path, data, 0o755)
}

func addToPath(dir string) (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, envKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	cur, _, _ := k.GetStringValue("Path")
	for _, p := range strings.Split(cur, ";") {
		if strings.EqualFold(strings.TrimRight(p, `\`), strings.TrimRight(dir, `\`)) {
			return false, nil
		}
	}
	next := strings.TrimRight(cur, ";")
	if next != "" {
		next += ";"
	}
	if err := k.SetExpandStringValue("Path", next+dir); err != nil {
		return false, err
	}
	broadcastEnv()
	return true, nil
}

func removeFromPath(dir string) (bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, envKey, registry.QUERY_VALUE|registry.SET_VALUE)
	if err != nil {
		return false, err
	}
	defer k.Close()
	cur, _, err := k.GetStringValue("Path")
	if err != nil {
		return false, nil
	}
	var keep []string
	removed := false
	for _, p := range strings.Split(cur, ";") {
		if strings.EqualFold(strings.TrimRight(p, `\`), strings.TrimRight(dir, `\`)) {
			removed = true
			continue
		}
		if p != "" {
			keep = append(keep, p)
		}
	}
	if !removed {
		return false, nil
	}
	if err := k.SetExpandStringValue("Path", strings.Join(keep, ";")); err != nil {
		return false, err
	}
	broadcastEnv()
	return true, nil
}

// broadcastEnv memberi tahu Explorer agar terminal baru membaca PATH yang baru.
func broadcastEnv() {
	u32 := syscall.NewLazyDLL("user32.dll")
	send := u32.NewProc("SendMessageTimeoutW")
	env, _ := syscall.UTF16PtrFromString("Environment")
	var res uintptr
	send.Call(0xffff, 0x1A, 0, uintptr(unsafe.Pointer(env)), 0x2, 3000, uintptr(unsafe.Pointer(&res)))
}

func writeUninstallEntry(dir string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, uninstKey, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	un := filepath.Join(dir, uninstName)
	for name, v := range map[string]string{
		"DisplayName":          "ssh3",
		"DisplayVersion":       version,
		"Publisher":            "ssh3",
		"InstallLocation":      dir,
		"DisplayIcon":          filepath.Join(dir, exeName),
		"UninstallString":      `"` + un + `" --uninstall`,
		"QuietUninstallString": `"` + un + `" --uninstall --silent`,
	} {
		if err := k.SetStringValue(name, v); err != nil {
			return err
		}
	}
	_ = k.SetDWordValue("NoModify", 1)
	_ = k.SetDWordValue("NoRepair", 1)
	return nil
}

func enableDaemon(dir string) error {
	run := fmt.Sprintf(`conhost.exe --headless "%s" daemon`, filepath.Join(dir, exeName))
	out, err := exec.Command("schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", taskName, "/TR", run).CombinedOutput()
	if err != nil {
		return fmt.Errorf("schtasks: %v: %s", err, strings.TrimSpace(string(out)))
	}
	_ = exec.Command("schtasks", "/Run", "/TN", taskName).Run()
	fmt.Println("`ssh3 daemon` akan berjalan otomatis saat login (tugas terjadwal", taskName+").")
	return nil
}

func disableDaemon() error {
	_ = exec.Command("schtasks", "/End", "/TN", taskName).Run()
	return exec.Command("schtasks", "/Delete", "/F", "/TN", taskName).Run()
}

// stopRunning menghentikan ssh3.exe dari folder pemasangan ini agar berkasnya bisa dihapus.
func stopRunning(dir string) {
	target := strings.ReplaceAll(filepath.Join(dir, exeName), "'", "''")
	script := "Get-Process ssh3 -ErrorAction SilentlyContinue | Where-Object { $_.Path -eq '" + target + "' } | Stop-Process -Force"
	_ = exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command", script).Run()
}
