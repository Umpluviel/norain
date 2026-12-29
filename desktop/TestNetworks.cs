#if UITEST
using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        async Task WaitForMarker(string file) {
            for(int i=0;i<250;i++) {
                if(File.Exists(file))return;
                await Task.Delay(100);
            }
            throw new IOException("Timed out waiting for "+Path.GetFileName(file));
        }

        async Task TestNetworkWindows(){
            string root=host.NetworkRoot;
            if(!Path.GetFullPath(root).StartsWith(Path.Combine(Path.GetTempPath(),"norain-multi-ui-"),StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Temporary UI profile required");
            try{
                if(!host.IsPrimary){
                    if(login.Enabled||!Text.Contains(host.NetworkLabel)||!tray.Text.Contains(host.NetworkLabel))
                        throw new Exception("Child session mixed up its label or login setting");
                    if(host.NetworkName=="校园"){
                        if(host.Attach||state!=null)throw new Exception("New network should be independent");
                        await host.Request(new{Action="create",Name="School"});
                    }else if(host.NetworkName=="CLI"){
                        if(!host.Attach||state==null||state.Device!="Existing")throw new Exception("Failed to attach");
                    }else throw new Exception("Unknown child");
                    for(int i=0;state==null&&i<75;i++){await Task.Delay(200);await RefreshState();}
                    if(state==null||state.IP!="10.66.0.1")throw new Exception("Wrong network");
                    File.WriteAllText(Path.Combine(root,host.NetworkName+".ready"),"ok");
                    await WaitForMarker(Path.Combine(root,"finish"));
                }else{
                    if(state==null||state.Device!="Primary")throw new Exception("Primary network lost");
                    var path=Path.Combine(root,"control.key");
                    var initial=File.ReadAllBytes(path);
                    var key=File.ReadAllBytes(Path.Combine(root,"device.key"));
                    await host.AddNetwork("校园");
                    await host.OpenNetwork("校园");
                    await WaitForMarker(Path.Combine(root,"校园.ready"));
                    await host.OpenNetwork("CLI");
                    await WaitForMarker(Path.Combine(root,"CLI.ready"));
                    var entries=await host.Networks();
                    if(entries.Length!=3||entries.Any(n=>!n.online||n.ip!="10.66.0.1")||
                        entries.Select(n=>n.owner_id).Distinct().Count()!=3)
                        throw new Exception("Duplicate virtual IPs were not isolated");
                    using(var dialog=NetworkDialog()){
                        dialog.Show(this);
                        var list=(ListView)dialog.Controls["Networks"];
                        for(int i=0;list.Items.Count<3&&i<100;i++)await Task.Delay(100);
                        if(list.Items.Count!=3||list.Columns.Cast<ColumnHeader>().Sum(c=>c.Width)>list.ClientSize.Width)
                            throw new Exception("Network manager clipped");
                        await Task.Delay(200);
                        using(var bmp=new Bitmap(dialog.Width,dialog.Height)){
                            dialog.DrawToBitmap(bmp,new Rectangle(Point.Empty,dialog.Size));
                            bmp.Save(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"networks.png"),System.Drawing.Imaging.ImageFormat.Png);
                        }
                        dialog.Close();
                    }
                    if(!initial.SequenceEqual(File.ReadAllBytes(path))||!key.SequenceEqual(File.ReadAllBytes(Path.Combine(root,"device.key"))))
                        throw new Exception("Switch replaced primary node");
                    await RefreshState();
                    if(state==null||state.Device!="Primary")throw new Exception("Wrong active session");
                }
                File.WriteAllText(Path.Combine(root,host.NetworkName+".pass"),"PASS");
            }catch(Exception ex){
                File.WriteAllText(Path.Combine(root,host.NetworkName+".fail"),ex.ToString());
            }finally{
                if(host.IsPrimary)File.WriteAllText(Path.Combine(root,"finish"),"ok");
                Quit();
            }
        }
    }
}
#endif
