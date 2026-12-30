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

        async Task TestArchiveList(Form dialog,ListView list){
            var toggle=(Button)dialog.Controls["BrowseArchives"];
            var change=(Button)dialog.Controls["ArchiveNetwork"];
            var open=(Button)dialog.Controls["OpenNetwork"];
            var refresh=(Button)dialog.Controls["RefreshNetworks"];
            if(toggle==null||change==null||open==null||refresh==null)
                throw new Exception("Missing network manager controls");
            foreach(var status in new[]{"revoked","dissolved","invalid"}){
                var entry=new NetworkEntry{name="Dormant",state=status,error=status=="invalid"?"未能验证":""};
                var row=new ListViewItem("Dormant"){Name=entry.name,Tag=entry};
                list.Items.Add(row);row.Selected=true;
                if(open.Enabled!=(status=="revoked")||change.Enabled!=(status!="invalid")||
                   status=="revoked"&&(entry.Role!="已退出"||open.Text!="重新申请加入")||
                   status=="dissolved"&&entry.Role!="已解散")
                    throw new Exception("Wrong actions for "+status);
                row.Remove();
            }
            list.Items["CLI"].Selected=true;
            if(change.Enabled)throw new Exception("Can archive a running network");
            list.Items["default"].Selected=true;
            if(change.Enabled)throw new Exception("Can archive the primary network");
            await host.AddNetwork("测试归档");
            refresh.PerformClick();
            await WaitForCatalog(list,"测试归档");
            list.Items["测试归档"].Selected=true;
            if(!change.Enabled||change.Text!="移除并归档")throw new Exception("Cannot archive idle child");
            await host.ChangeNetwork("archive",(NetworkEntry)list.Items["测试归档"].Tag);
            toggle.PerformClick();
            await WaitForCatalog(list,"测试归档");
            list.Items["测试归档"].Selected=true;
            if(list.Items.Count!=1||change.Text!="永久删除"||!change.Enabled||!open.Enabled||open.Text!="恢复到列表"||
               dialog.Controls["SharedAdapter"].Visible)
                throw new Exception("Incorrect archive list");
            await host.ChangeNetwork("restore",(NetworkEntry)list.Items["测试归档"].Tag);
            toggle.PerformClick();
            await WaitForCatalog(list,"测试归档");
            if(list.Items.Count!=4)throw new Exception("Restore lost networks");
            await host.ChangeNetwork("archive",(NetworkEntry)list.Items["测试归档"].Tag);
            var archived=(await host.Networks(true)).Single();
            await host.ChangeNetwork("delete",archived);
            if((await host.Networks(true)).Length!=0||(await host.Networks()).Length!=3)
                throw new Exception("Removing archived profile affected other entries");
        }

        static async Task WaitForCatalog(ListView list,string name){
            for(int i=0;i<100;i++){
                if(list.Enabled&&list.Items.ContainsKey(name))return;
                await Task.Delay(100);
            }
            throw new IOException("Timed out loading "+name);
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
                        var choice=welcome.Controls.Find("SharedNetwork",true).SingleOrDefault() as CheckBox;
                        if(choice==null||choice.Checked||!choice.Enabled)
                            throw new Exception("Shared administration must be optional and off by default");
                        // Reveal only the isolated UITEST fixture. The normal host
                        // device name must never appear in the screenshot.
                        var mockName=choice.Parent.Controls.OfType<TextBox>().OrderBy(c=>c.Top).First();
                        mockName.Text="School";
                        using(var bmp=new Bitmap(welcome.Width,welcome.Height)){
                            welcome.DrawToBitmap(bmp,new Rectangle(Point.Empty,welcome.Size));
                            bmp.Save(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"shared-create.png"),System.Drawing.Imaging.ImageFormat.Png);
                        }
                        choice.Checked=true;
                        await host.Request(new{Action="create-shared",Name="School"});
                    }else if(host.NetworkName=="CLI"){
                        if(!host.Attach||state==null||state.Device!="Existing")throw new Exception("Failed to attach");
                    }else throw new Exception("Unknown child");
                    for(int i=0;state==null&&i<75;i++){await Task.Delay(200);await RefreshState();}
                    if(state==null||state.IP!="10.66.0.1")throw new Exception("Wrong network");
                    if(!host.SkipAutoTun||state.System)
                        throw new Exception("Opening a network must suppress automatic TUN activation");
                    if(host.NetworkName=="校园"){
                        if(!state.Shared||!summary.Text.Contains("全员共管"))
                            throw new Exception("Missing shared network summary");
                        await TestSharedAuthority();
                    }
                    File.WriteAllText(Path.Combine(root,host.NetworkName+".ready"),"ok");
                    await WaitForMarker(Path.Combine(root,"finish"));
                }else{
                    if(state==null||state.Device!="Primary")throw new Exception("Primary network lost");
                    var path=Path.Combine(root,"control.key");
                    var initial=File.ReadAllBytes(path);
                    var key=File.ReadAllBytes(Path.Combine(root,"device.key"));
                    await TestAppProxyDialog();
                    await host.AddNetwork("校园");
                    await host.OpenNetwork("校园");
                    await WaitForMarker(Path.Combine(root,"校园.ready"));
                    await host.OpenNetwork("CLI");
                    await WaitForMarker(Path.Combine(root,"CLI.ready"));
                    var entries=await host.Networks();
                    if(entries.Length!=3||entries.Any(n=>!n.online||n.ip!="10.66.0.1")||
                        entries.Select(n=>n.owner_id).Distinct().Count()!=3||
                        entries.Single(x=>x.name=="校园").Role!="全员共管"||entries.Count(x=>x.shared)!=1)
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
                        TestSharedAdapter(dialog,entries);
                        await TestArchiveList(dialog,list);
                        dialog.Close();
                    }
                    await TestAuthorityDialog();
                    TestPublicTLS();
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
