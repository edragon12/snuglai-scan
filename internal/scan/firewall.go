package scan

import (
	"os"
	"path/filepath"
	"strings"

	"snuglai-scan/internal/model"
)

// readFirewall gathers host firewall context with read-only queries. It never
// runs sudo and never prompts. Unreadable state is reported as "unknown".
func (s *Scanner) readFirewall() model.FirewallInfo {
	unknown := model.FirewallInfo{Status: "unknown", Detail: "firewall state could not be read without elevated privileges"}
	switch s.cfg.OS {
	case "darwin":
		return s.readDarwinFirewall(unknown)
	case "linux":
		return s.readLinuxFirewall(unknown)
	case "windows":
		return s.readWindowsFirewall(unknown)
	}
	return unknown
}

func (s *Scanner) readDarwinFirewall(unknown model.FirewallInfo) model.FirewallInfo {
	info := unknown
	if out, err := s.fwRun("socketfilterfw_global"); err == nil {
		info.Source = "socketfilterfw --getglobalstate"
		low := strings.ToLower(out)
		switch {
		case strings.Contains(low, "enabled") || strings.Contains(low, "on"):
			info.Status = "on"
			info.Detail = firstLine(strings.TrimSpace(out))
		case strings.Contains(low, "disabled") || strings.Contains(low, "off"):
			info.Status = "off"
			info.Detail = firstLine(strings.TrimSpace(out))
		default:
			info.Detail = firstLine(strings.TrimSpace(out))
		}
	}
	if out, err := s.fwRun("socketfilterfw_stealth"); err == nil {
		low := strings.ToLower(out)
		switch {
		case strings.Contains(low, "enabled") || strings.Contains(low, "on"):
			info.Stealth = "on"
		case strings.Contains(low, "disabled") || strings.Contains(low, "off"):
			info.Stealth = "off"
		}
		if info.Source == "" {
			info.Source = "socketfilterfw --getstealthmode"
		}
	}
	return info
}

func (s *Scanner) readLinuxFirewall(unknown model.FirewallInfo) model.FirewallInfo {
	// Prefer a world-readable ufw config over running ufw, which often requires root.
	conf := filepath.Join(s.cfg.SysRoot, "etc/ufw/ufw.conf")
	if b, err := os.ReadFile(conf); err == nil {
		enabled := ""
		for _, ln := range strings.Split(string(b), "\n") {
			ln = strings.TrimSpace(ln)
			if strings.HasPrefix(strings.ToUpper(ln), "ENABLED=") {
				enabled = strings.Trim(strings.TrimPrefix(ln, "ENABLED="), `"' `)
				enabled = strings.Trim(strings.TrimPrefix(enabled, "enabled="), `"' `)
			}
		}
		switch strings.ToLower(enabled) {
		case "yes", "true", "1":
			return model.FirewallInfo{Status: "on", Detail: "ufw enabled (from ufw.conf)", Source: "/etc/ufw/ufw.conf"}
		case "no", "false", "0":
			return model.FirewallInfo{Status: "off", Detail: "ufw disabled (from ufw.conf)", Source: "/etc/ufw/ufw.conf"}
		}
	}
	if out, err := s.fwRun("ufw_status"); err == nil {
		low := strings.ToLower(out)
		if strings.Contains(low, "need to be root") || strings.Contains(low, "permission denied") || strings.Contains(low, "you need to be root") {
			// fall through; never retry with sudo
		} else if strings.Contains(low, "status: active") {
			return model.FirewallInfo{Status: "on", Detail: "ufw status: active", Source: "ufw status"}
		} else if strings.Contains(low, "status: inactive") {
			return model.FirewallInfo{Status: "off", Detail: "ufw status: inactive", Source: "ufw status"}
		}
	}
	if out, err := s.fwRun("nft_tables"); err == nil {
		low := strings.ToLower(out)
		if strings.Contains(low, "operation not permitted") || strings.Contains(low, "permission denied") || strings.Contains(low, "need to be root") {
			return unknown
		}
		if strings.TrimSpace(out) == "" {
			return model.FirewallInfo{Status: "off", Detail: "nftables has no tables", Source: "nft list tables"}
		}
		return model.FirewallInfo{Status: "on", Detail: "nftables tables present", Source: "nft list tables"}
	}
	return unknown
}

func (s *Scanner) readWindowsFirewall(unknown model.FirewallInfo) model.FirewallInfo {
	out, err := s.fwRun("netsh_fw")
	if err != nil {
		return unknown
	}
	low := strings.ToLower(out)
	info := model.FirewallInfo{Source: "netsh advfirewall show currentprofile", Detail: firstLine(strings.TrimSpace(out))}
	switch {
	case strings.Contains(low, "state") && strings.Contains(low, "on"):
		info.Status = "on"
	case strings.Contains(low, "state") && strings.Contains(low, "off"):
		info.Status = "off"
	default:
		info.Status = "unknown"
		info.Detail = "Windows firewall state could not be parsed"
	}
	return info
}

// fwRun runs an allow-listed read-only firewall query. Live runs use lookTool so a
// missing binary is "unknown", never a prompt.
func (s *Scanner) fwRun(key string) (string, error) {
	if s.cfg.NetCmd != nil || s.cfg.SysRoot != "/" {
		return s.netRun(key)
	}
	argv, ok := netCommands[key]
	if !ok {
		return "", os.ErrNotExist
	}
	bin := argv[0]
	if !strings.Contains(bin, "/") {
		p, found := lookTool(bin)
		if !found {
			return "", os.ErrNotExist
		}
		bin = p
	} else if !isExecFile(bin) {
		return "", os.ErrNotExist
	}
	return runCmd(bin, argv[1:]...)
}
