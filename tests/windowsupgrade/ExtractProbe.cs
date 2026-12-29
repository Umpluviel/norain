// Call the embedded production transaction without showing UI or applying
// registry, shortcut or PATH changes. A separate process loads each version.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using System.Threading;

static class ExtractProbe {
    static int Main(string[] args) {
        Console.OutputEncoding = new UTF8Encoding(false);
        bool injected = false, released = false, launching = false;
        TcpListener collision = null;
        Thread crash = null;
        int crashedPid = 0;
        Exception fault = null;
        try {
            string root = Path.GetFullPath(args[1]);
            if (!String.Equals(Path.GetDirectoryName(root), Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                || !Path.GetFileName(root).StartsWith("norain-setup-test-")
                || !File.Exists(Path.Combine(root, ".isolated-test"))) {
                throw new IOException("Expected a disposable installer test directory.");
            }
            Console.SetError(new StreamWriter(Path.Combine(root,"probe-error.txt"),false,new UTF8Encoding(false)){ AutoFlush=true });
            string dir = Path.Combine(root, "测试程序 bin");
            string profile = Path.Combine(root, "设备 profile");
            var setup = Assembly.LoadFrom(args[0]).GetType("Setup",true);
            var extract = setup.GetMethod("Extract", BindingFlags.Static | BindingFlags.NonPublic);
            Action<int,string> progress = (n,s) => { if(n==96) launching = true; };
            Action<Stack<Action>> configure = undo => {
                if (args[2] == "interrupt") Environment.Exit(42);
                if (args[2] == "crash") {
                    // This is the installer transaction for our private bin.
                    // Pin both the PID and start time of its child. Never
                    // search for processes by name or trust a control file PID.
                    var tx = undo.GetType().GetField("Tx").GetValue(undo);
                    var pid = tx.GetType().GetProperty("NewPID");
                    var started = tx.GetType().GetProperty("NewStarted");
                    crash = new Thread(() => {
                        try {
                            var deadline = Stopwatch.StartNew();
                            while ((long)started.GetValue(tx,null)==0 || !File.Exists(Path.Combine(profile,"control.key"))) {
                                if (deadline.ElapsedMilliseconds>15000) throw new TimeoutException("Candidate never opened its control endpoint.");
                                Thread.Sleep(10);
                            }
                            using(var child = Process.GetProcessById((int)pid.GetValue(tx,null))) {
                                if (child.StartTime.ToUniversalTime().Ticks!=(long)started.GetValue(tx,null)
                                    || !String.Equals(child.MainModule.FileName,Path.Combine(dir,"norain3.exe"),StringComparison.OrdinalIgnoreCase))
                                    throw new Exception("Unexpected candidate identity");
                                // Let the first heartbeat become available, then crash while
                                // the installer still has to prove sustained readiness.
                                while (File.GetLastWriteTimeUtc(Path.Combine(profile,"status.json")).Ticks < child.StartTime.ToUniversalTime().Ticks) {
                                    if (deadline.ElapsedMilliseconds>15000 || child.HasExited)
                                        throw new TimeoutException("Candidate never published a heartbeat.");
                                    Thread.Sleep(20);
                                }
                                Thread.Sleep(350);
                                child.Kill();
                                if (!child.WaitForExit(5000)) throw new Exception("Test child did not exit");
                                crashedPid=child.Id;
                            }
                        } catch(Exception exc) { fault = exc; }
                    });
                    crash.IsBackground = true;
                    crash.Start();
                }
                if (args[2] == "collision") {
                    // The old instance must have stopped before this point.
                    // The replacement must actually fail to bind its listener.
                    collision = new TcpListener(IPAddress.Loopback, int.Parse(args[3]));
                    collision.ExclusiveAddressUse = true;
                    collision.Start();
                    injected = true;
                    undo.Push(() => {
                        collision.Stop();
                        released = true;
                    });
                }
            };
            if (args[2] == "baseline") {
                extract.Invoke(null, new object[]{dir, profile, progress});
            } else {
                extract.Invoke(null, new object[]{dir, profile, progress, configure});
            }
            if (args[2] == "collision") throw new Exception("Unexpected install success while candidate port is held.");
            return 0;
        } catch (TargetInvocationException e) {
            if (crash != null) {
                crash.Join();
                if (fault != null) Console.Error.WriteLine(fault);
                if (crashedPid>0 && e.InnerException!=null && e.InnerException.Message.Contains("已恢复原程序和节点")) {
                    Console.WriteLine("Forced candidate crash after first heartbeat, isolated PID "+crashedPid);
                    return 34;
                }
            }
            if (args[2] == "blocked-recovery" && e.InnerException != null && e.InnerException.Message.Contains("自动恢复未完成")) return 35;
            if (args[2] == "unrelated" && e.InnerException != null && e.InnerException.Message.Contains("control.key")) return 33;
            if (args[2] == "recover" && e.InnerException != null && e.InnerException.Message.Contains("已恢复")) return 32;
            if (injected && released && launching) {
                Console.WriteLine("Rollback callback ran after the candidate lost its listener port.");
                return 31;
            }
            Console.Error.WriteLine(e.InnerException ?? e);
            return 1;
        } catch (Exception e) {
            Console.Error.WriteLine(e);
            return 1;
        } finally {
            if (collision != null) collision.Stop();
        }
    }
}
