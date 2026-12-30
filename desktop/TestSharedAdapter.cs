#if UITEST
using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        // Exercise the mapping controls without requesting UAC or touching a real NIC.
        void TestSharedAdapter(Form catalog,NetworkEntry[] entries){
            var probe=Guid.NewGuid().ToString("N");
            using(var links=new AdapterSignals(probe,new[]{1,8}))
            using(var evt=System.Threading.EventWaitHandle.OpenExisting(@"Local\Norain3.MultiLink."+probe+".8")){
                if(links.Active(1)||links.Active(8))throw new Exception("Shared port marked ready before IPC");
                evt.Set();
                if(links.Active(1)||!links.Active(8))throw new Exception("Shared link status mixed across subnets");
                evt.Reset();
                if(links.Active(8))throw new Exception("Retired port still shown as connected");
            }
            var open=catalog.Controls["SharedAdapter"];
            if(open==null||!open.Visible||!open.Enabled)throw new Exception("Missing shared adapter action");
            var stable=new[]{
                new NetworkEntry{name="A",state="owner",online=true,ip="10.66.0.1",device_id=new string('a',64)},
                new NetworkEntry{name="B",state="member",online=true,ip="10.66.0.1",device_id=new string('b',64)}
            };
            if(AdapterMapping.Choices(stable)[1].IP!="198.19.2.1")throw new Exception("Initial slot changed");
            stable[0].online=false;
            if(AdapterMapping.Choices(stable).Single().IP!="198.19.2.1")throw new Exception("Offline neighbor changed the next slot");
            stable[1].slot=8;
            using(var reopened=SharedAdapterDialog(stable)){
                var saved=(ListView)reopened.Controls["AdapterNetworks"];
                if(saved.Items["B"].SubItems[3].Text!="198.19.8.1")throw new Exception("Reopened dialog ignored the saved slot");
            }
            var sample=entries.Concat(new[]{
                new NetworkEntry{name="Offline",state="owner",online=false,ip="10.66.0.1"},
                new NetworkEntry{name="Left",state="revoked",online=true,ip="10.66.0.1"}
            }).ToArray();
            using(var dialog=SharedAdapterDialog(sample)){
                dialog.Show(catalog);
                var list=(ListView)dialog.Controls["AdapterNetworks"];
                var start=dialog.Controls["StartAdapter"];
                if(list.Items.Count!=3||list.CheckedItems.Count!=0||start.Enabled||dialog.Controls["StopAdapter"].Enabled)
                    throw new Exception("Only active networks can share an adapter and none should be selected initially");
                var first=list.Items["default"];
                var second=list.Items["校园"];
                first.Checked=second.Checked=true;
                second.Selected=true;
                var slot=(NumericUpDown)dialog.Controls["AdapterSlot"];
                slot.Value=1;
                if(start.Enabled)throw new Exception("Allowed ambiguous subnets");
                slot.Value=8;
                if(!start.Enabled||first.SubItems[3].Text!="198.19.1.1"||second.SubItems[3].Text!="198.19.8.1")
                    throw new Exception("Shared adapter did not distinguish equal IPs");
                var maps=list.CheckedItems.Cast<ListViewItem>().Select(i=>(AdapterMapping)i.Tag).ToArray();
                string nonce=new string('c',32);
                string[] expected={"-dir",host.NetworkRoot,"networks","tun","-map","default=1@"+entries.Single(e=>e.name=="default").device_id+"@10.66.0.1",
                    "-map","校园=8@"+entries.Single(e=>e.name=="校园").device_id+"@10.66.0.1","-apply","-until",nonce,"-parent","1234"};
                if(!host.AdapterArgs(maps,nonce,1234).SequenceEqual(expected))
                    throw new Exception("Wrong identity or arguments for shared adapter");
                if(list.Columns.Cast<ColumnHeader>().Sum(c=>c.Width)>list.ClientSize.Width)
                    throw new Exception("Shared adapter grid clipped");
                foreach(Control c in dialog.Controls){
                    if(!dialog.ClientRectangle.Contains(c.Bounds))throw new Exception("Clipped adapter control "+c.Name);
                    if(c is Button&&dialog.Controls.Cast<Control>().Any(other=>c!=other&&c.Bounds.IntersectsWith(other.Bounds)))
                        throw new Exception("Adapter button overlaps "+c.Text);
                }
                using(var bitmap=new Bitmap(dialog.Width,dialog.Height)){
                    dialog.DrawToBitmap(bitmap,new Rectangle(Point.Empty,dialog.Size));
                    bitmap.Save(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"shared-adapter.png"),System.Drawing.Imaging.ImageFormat.Png);
                }
                dialog.Close();
            }
        }
    }
}
#endif
