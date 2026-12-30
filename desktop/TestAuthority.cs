#if UITEST
using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        async Task TestSharedAuthority(){
            using(var dialog=AuthorityDialog()){
                dialog.Show(this);
                var list=(ListView)dialog.Controls["AuthorityMembers"];
                for(int i=0;i<100&&list.Items.Count==0;i++)await Task.Delay(100);
                if(list.Items.Count!=1||list.Items[0].SubItems[2].Text!="全员共管")
                    throw new Exception("Incorrect shared management label");
                list.Items[0].Selected=true;
                if(dialog.Controls["AuthorityTransfer"].Visible||dialog.Controls["AuthorityDelegate"].Visible||
                   dialog.Controls["AuthorityRevoke"].Visible||!dialog.Controls["AuthorityDissolve"].Enabled||
                   !dialog.Controls["AuthorityInvite"].Enabled||dialog.Controls["AuthorityRemove"].Enabled||
                   !dialog.Controls["AuthorityExits"].Enabled||dialog.Controls["NetworkIdentity"].Text.Length!=64)
                    throw new Exception("Incorrect shared management controls");
                using(var bmp=new Bitmap(dialog.Width,dialog.Height)){
                    dialog.DrawToBitmap(bmp,new Rectangle(Point.Empty,dialog.Size));
                    bmp.Save(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"shared-authority.png"),System.Drawing.Imaging.ImageFormat.Png);
                }
                dialog.Close();
            }
        }
        // test-networks.ps1 creates this isolated owner with no peers.
        async Task TestAuthorityDialog(){
            var panel=new AuthorityPanel(this);
            using(var dialog=panel.dialog){
                dialog.Show(this);
                var list=(ListView)dialog.Controls["AuthorityMembers"];
                for(int i=0;i<100&&list.Items.Count==0;i++)await Task.Delay(100);
                if(list.Items.Count!=1||list.Items[0].SubItems[0].Text!="Primary"||
                   list.Columns.Cast<ColumnHeader>().Sum(c=>c.Width)>list.ClientSize.Width)
                    throw new Exception("Cannot display isolated network owner in authority dialog");
                list.Items[0].Selected=true;
                if(dialog.Controls["AuthorityTransfer"].Enabled||dialog.Controls["AuthorityDelegate"].Enabled||
                   !dialog.Controls["AuthorityDissolve"].Enabled||dialog.Controls["AuthorityFingerprint"].Text.Length!=64)
                    throw new Exception("Incorrect selection or owner actions");
                using(var grants=panel.DelegationDialog(new AuthorityMember{name="Offline",id=new string('d',64)},
                    new AuthorityMember{active=true,redelegate=true,scopes=new[]{"invite","leave"}},false)){
                    grants.Show(dialog);
                    if(!grants.Controls["Allowinvite"].Enabled||!grants.Controls["Allowleave"].Enabled||
                       grants.Controls["Allowremove"].Enabled||grants.Controls["Allowexit"].Enabled||
                       grants.Controls["ConfirmGrant"].Enabled)
                        throw new Exception("Re-delegation scope filtering failed");
                    ((CheckBox)grants.Controls["Allowinvite"]).Checked=true;
                    if(!grants.Controls["ConfirmGrant"].Enabled)
                        throw new Exception("Cannot select an allowed delegation scope");
                    grants.Close();
                }
                using(var bmp=new Bitmap(dialog.Width,dialog.Height)){
                    dialog.DrawToBitmap(bmp,new Rectangle(Point.Empty,dialog.Size));
                    bmp.Save(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"authority.png"),System.Drawing.Imaging.ImageFormat.Png);
                }
                dialog.Close();
            }
        }
    }
}
#endif
