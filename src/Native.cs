using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace ConnWatch
{
    public class TcpEntry
    {
        public int State;
        public string LocalIp;
        public int LocalPort;
        public string RemoteIp;
        public int RemotePort;
        public int Pid;
        public bool V4;
        public int RawLocalAddr, RawLocalPort, RawRemoteAddr, RawRemotePort;
    }

    public static class Native
    {
        public const int Listen = 2, SynSent = 3, Established = 5;

        [DllImport("iphlpapi.dll", SetLastError = true)]
        static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

        [DllImport("kernel32.dll", SetLastError = true)]
        static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

        [DllImport("kernel32.dll")]
        static extern bool CloseHandle(IntPtr h);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool QueryFullProcessImageName(IntPtr h, int flags, StringBuilder name, ref int size);

        [DllImport("dwmapi.dll")]
        public static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

        public static List<TcpEntry> GetTcpTable()
        {
            var list = new List<TcpEntry>();
            Read(2, list);
            Read(23, list);
            return list;
        }

        static void Read(int af, List<TcpEntry> list)
        {
            int size = 0;
            GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, 5, 0);
            for (int attempt = 0; attempt < 4; attempt++)
            {
                size += 8192;
                IntPtr buf = Marshal.AllocHGlobal(size);
                try
                {
                    uint r = GetExtendedTcpTable(buf, ref size, false, af, 5, 0);
                    if (r == 122) continue;
                    if (r != 0) return;
                    int n = Marshal.ReadInt32(buf);
                    int rowSize = af == 2 ? 24 : 56;
                    for (int i = 0; i < n; i++)
                    {
                        IntPtr row = buf + 4 + i * rowSize;
                        var e = new TcpEntry();
                        if (af == 2)
                        {
                            e.State = Marshal.ReadInt32(row, 0);
                            e.LocalIp = V4(Marshal.ReadInt32(row, 4));
                            e.LocalPort = Port(Marshal.ReadInt32(row, 8));
                            e.RemoteIp = V4(Marshal.ReadInt32(row, 12));
                            e.RemotePort = Port(Marshal.ReadInt32(row, 16));
                            e.Pid = Marshal.ReadInt32(row, 20);
                            e.V4 = true;
                            e.RawLocalAddr = Marshal.ReadInt32(row, 4); e.RawLocalPort = Marshal.ReadInt32(row, 8);
                            e.RawRemoteAddr = Marshal.ReadInt32(row, 12); e.RawRemotePort = Marshal.ReadInt32(row, 16);
                        }
                        else
                        {
                            e.LocalIp = V6(row, 0);
                            e.LocalPort = Port(Marshal.ReadInt32(row, 20));
                            e.RemoteIp = V6(row, 24);
                            e.RemotePort = Port(Marshal.ReadInt32(row, 44));
                            e.State = Marshal.ReadInt32(row, 48);
                            e.Pid = Marshal.ReadInt32(row, 52);
                        }
                        list.Add(e);
                    }
                    return;
                }
                finally { Marshal.FreeHGlobal(buf); }
            }
        }

        [StructLayout(LayoutKind.Sequential)]
        struct MIB_TCPROW { public int State, LocalAddr, LocalPort, RemoteAddr, RemotePort; }

        [DllImport("iphlpapi.dll")]
        static extern int SetTcpEntry(ref MIB_TCPROW row);

        /// <summary>Drops a process's live IPv4 TCP connections (needs admin). Returns how many were cut.</summary>
        public static int KillConnections(int pid)
        {
            int n = 0;
            foreach (var e in GetTcpTable())
            {
                if (e.Pid != pid || !e.V4 || (e.State != Established && e.State != SynSent)) continue;
                var row = new MIB_TCPROW { State = 12, LocalAddr = e.RawLocalAddr, LocalPort = e.RawLocalPort, RemoteAddr = e.RawRemoteAddr, RemotePort = e.RawRemotePort };
                if (SetTcpEntry(ref row) == 0) n++;
            }
            return n;
        }

        static int Port(int v) { return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF); }

        static string V4(int v) { return new IPAddress((long)(uint)v).ToString(); }

        static string V6(IntPtr row, int offset)
        {
            var b = new byte[16];
            Marshal.Copy(row + offset, b, 0, 16);
            var s = new IPAddress(b).ToString();
            if (s.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase) && s.IndexOf('.') > 0) s = s.Substring(7);
            return s;
        }

        public static string GetProcessPath(int pid)
        {
            IntPtr h = OpenProcess(0x1000, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString(0, size) : null;
            }
            finally { CloseHandle(h); }
        }

        public static bool IsLocal(string ip)
        {
            if (ip.StartsWith("::ffff:", StringComparison.OrdinalIgnoreCase)) ip = ip.Substring(7);
            IPAddress a;
            if (!IPAddress.TryParse(ip, out a)) return false;
            if (IPAddress.IsLoopback(a)) return true;
            byte[] b = a.GetAddressBytes();
            if (a.AddressFamily == AddressFamily.InterNetworkV6)
            {
                if (a.Equals(IPAddress.IPv6Any) || a.IsIPv6LinkLocal || a.IsIPv6SiteLocal || a.IsIPv6Multicast) return true;
                return (b[0] & 0xfe) == 0xfc;
            }
            if (b[0] == 10 || b[0] == 127 || b[0] == 0) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
            if (b[0] >= 224) return true;
            return false;
        }
    }
}
