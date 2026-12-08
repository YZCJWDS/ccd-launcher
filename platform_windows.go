//go:build windows

package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

var (
	iphlpapi                = syscall.NewLazyDLL("iphlpapi.dll")
	procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")
)

const (
	tcpTableOwnerPID  = 5
	afInet            = 2
	afInet6           = 23
	mibTCPStateListen = 2
)

// row layouts of MIB_TCPROW_OWNER_PID / MIB_TCP6ROW_OWNER_PID. The rows are
// parsed straight out of the returned buffer, so only the field offsets matter.
const (
	ipv4RowSize    = 24
	ipv4StateOff   = 0
	ipv4LocalAddr  = 4
	ipv4LocalPort  = 8
	ipv4OwnerPID   = 20
	ipv6RowSize    = 56
	ipv6LocalAddr  = 0
	ipv6LocalPort  = 20
	ipv6StateOff   = 44
	ipv6OwnerPID   = 52
	errInsuffBufer = 122
)

// listenEntries enumerates listening sockets on port through the native TCP
// table, which also yields the owning pid. No locale-dependent netstat parsing.
func listenEntries(port int) ([]listenerEntry, error) {
	var out []listenerEntry
	for _, family := range []uint32{afInet, afInet6} {
		buf, err := getExtendedTCPTable(family)
		if err != nil {
			continue
		}
		if len(buf) < 4 {
			continue
		}
		count := int(binary.LittleEndian.Uint32(buf[0:4]))
		rows := buf[4:]
		size := ipv4RowSize
		if family == afInet6 {
			size = ipv6RowSize
		}
		for i := 0; i < count; i++ {
			off := i * size
			if off+size > len(rows) {
				break
			}
			row := rows[off : off+size]
			var stateOff, addrOff, portOff, pidOff int
			if family == afInet6 {
				stateOff, addrOff, portOff, pidOff = ipv6StateOff, ipv6LocalAddr, ipv6LocalPort, ipv6OwnerPID
			} else {
				stateOff, addrOff, portOff, pidOff = ipv4StateOff, ipv4LocalAddr, ipv4LocalPort, ipv4OwnerPID
			}
			if binary.LittleEndian.Uint32(row[stateOff:stateOff+4]) != mibTCPStateListen {
				continue
			}
			// the port is stored in network byte order in the low word
			p := int(binary.BigEndian.Uint16(row[portOff : portOff+2]))
			if p != port {
				continue
			}
			var ip net.IP
			if family == afInet6 {
				ip = net.IP(append([]byte(nil), row[addrOff:addrOff+16]...))
			} else {
				ip = net.IP(append([]byte(nil), row[addrOff:addrOff+4]...))
			}
			out = append(out, listenerEntry{
				Addr:     ip.String(),
				Port:     port,
				PID:      int(binary.LittleEndian.Uint32(row[pidOff : pidOff+4])),
				Loopback: isLoopbackIP(ip),
			})
		}
	}
	return out, nil
}

func getExtendedTCPTable(family uint32) ([]byte, error) {
	var size uint32
	r, _, _ := procGetExtendedTcpTable.Call(0, uintptr(unsafe.Pointer(&size)), 0, uintptr(family), tcpTableOwnerPID, 0)
	if r != errInsuffBufer && r != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable sizing failed: %d", r)
	}
	if size == 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable returned an empty table")
	}
	buf := make([]byte, size)
	r, _, err := procGetExtendedTcpTable.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), tcpTableOwnerPID, 0)
	if r != 0 {
		if err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("GetExtendedTcpTable failed: %d", r)
	}
	return buf, nil
}

// processStartTime returns the process creation time (FILETIME ticks). Together
// with the pid it detects pid reuse.
func processStartTime(pid int) (int64, bool) {
	if pid <= 0 {
		return 0, false
	}
	h, err := syscall.OpenProcess(0x1000 /*PROCESS_QUERY_LIMITED_INFORMATION*/, false, uint32(pid))
	if err != nil {
		return 0, false
	}
	defer syscall.CloseHandle(h)
	var creation, exit, kernel, user syscall.Filetime
	if err := syscall.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, false
	}
	return int64(creation.HighDateTime)<<32 | int64(creation.LowDateTime), true
}

// processCommandLine reads the command line of pid through WMI. It is only
// used on the rare path where the launcher must decide whether an ssh process
// it does not have a record for is one of its own; when the query fails the
// caller treats the process as unverified and leaves it alone.
func processCommandLine(pid int) (string, bool) {
	if pid <= 0 {
		return "", false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	script := "(Get-CimInstance Win32_Process -Filter \"ProcessId=" + strconv.Itoa(pid) + "\").CommandLine"
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return "", false
	}
	line := trimLine(string(out))
	if line == "" {
		return "", false
	}
	return line, true
}

// commandLineAuthoritative is false on Windows: the command line is only
// available through WMI, so an unreadable command line leaves the decision to
// the pid/start-time/listener evidence instead of blocking it.
const commandLineAuthoritative = false
