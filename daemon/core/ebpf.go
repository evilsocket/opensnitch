package core

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
	"github.com/evilsocket/opensnitch/daemon/log"
)

// BTFPath is an optional path to a kernel BTF file, used to relocate the CO-RE
// modules on kernels built without BTF (CONFIG_DEBUG_INFO_BTF=n). It is set
// from the -btf-path flag; empty means use the running kernel's own BTF.
var BTFPath string

// LoadEbpfModule loads the given eBPF module, from the given path if specified.
// Otherwise t'll try to load the module from several default paths.
func LoadEbpfModule(module, path string) (m *ebpf.Collection, err error) {
	var (
		modulesDir = "/opensnitchd/ebpf"
		paths      = []string{
			fmt.Sprint("/usr/local/lib", modulesDir),
			fmt.Sprint("/usr/lib", modulesDir),
			fmt.Sprint("/etc/opensnitchd"), // Deprecated: will be removed in future versions.
		}
	)

	// if path has been specified, try to load the module from there.
	if path != "" {
		paths = []string{path}
	}

	modulePath := ""
	moduleError := fmt.Errorf(`Module not found (%s) in any of the paths.
You may need to install the corresponding package`, module)

	logLevel := ebpf.LogLevel(0)
	if log.GetLogLevel() == log.DEBUG {
		logLevel = (ebpf.LogLevelBranch | ebpf.LogLevelInstruction | ebpf.LogLevelStats)
	}
	collOpts := ebpf.CollectionOptions{
		Programs: ebpf.ProgramOptions{LogLevel: logLevel},
	}

	// The modules are built with BPF CO-RE: they're relocated against the
	// running kernel's BTF (/sys/kernel/btf/vmlinux). A kernel built without
	// BTF (CONFIG_DEBUG_INFO_BTF=n, e.g. some embedded kernels) has no such
	// file. Allow an external BTF to be supplied through the -btf-path flag,
	// with a couple of common locations as a fallback, so eBPF still works
	// there. Without one NewCollectionWithOptions fails below and the user is
	// told to switch to the 'proc' monitor method.
	if !Exists("/sys/kernel/btf/vmlinux") {
		btfPath := BTFPath
		if btfPath == "" {
			for _, p := range []string{
				fmt.Sprint("/boot/vmlinux-", GetKernelVersion()),
				fmt.Sprint("/lib/modules/", GetKernelVersion(), "/vmlinux"),
			} {
				if Exists(p) {
					btfPath = p
					break
				}
			}
		}
		if btfPath != "" {
			if spec, berr := btf.LoadSpec(btfPath); berr == nil {
				collOpts.Programs.KernelTypes = spec
				log.Info("[eBPF] the kernel has no BTF; using external BTF from %s", btfPath)
			} else {
				log.Warning("[eBPF] couldn't load external BTF from %s: %s", btfPath, berr)
			}
		} else {
			log.Warning("[eBPF] the kernel has no BTF (/sys/kernel/btf/vmlinux); pass -btf-path with a BTF file for this kernel, or use the 'proc' process monitor method")
		}
	}

	for _, p := range paths {
		modulePath = fmt.Sprint(p, "/", module)
		log.Debug("[eBPF] trying to load %s", modulePath)
		if !Exists(modulePath) {
			continue
		}
		specs, err := ebpf.LoadCollectionSpec(modulePath)
		if err != nil {
			log.Error("[eBPF] module specs error: %s", err)
			continue
		}
		m, err := ebpf.NewCollectionWithOptions(specs, collOpts)
		if err != nil {
			log.Error("[eBPF] module collection error: %s", err)
			continue
		}

		log.Info("[eBPF] module loaded: %s", modulePath)
		return m, nil
	}
	moduleError = fmt.Errorf(`
unable to load eBPF module (%s). Your kernel version (%s) might not be compatible.
If this error persists, change process monitor method to 'proc'`, module, GetKernelVersion())

	return m, moduleError
}
