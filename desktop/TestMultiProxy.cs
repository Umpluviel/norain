#if UITEST
using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        async Task TestAppProxyDialog(){
            // The isolated primary node in test-networks has no peers or exit grants.
            using(var dialog=AppProxyDialog()){
                dialog.Show(this);
                var status=dialog.Controls["AppStatus"];
                for(int i=0;i<100&&status.Text!="未配置";i++)await Task.Delay(100);
                if(status.Text!="未配置"||dialog.Controls["AppStart"].Enabled||
                   dialog.Controls["AppCredentials"].Enabled||dialog.Controls["AppStop"].Enabled||
                   dialog.Controls["AppRevoke"].Enabled||dialog.Controls["AppPort"].Text!="0")
                    throw new Exception("Unexpected app proxy state for new profile. "+dialog.Controls["AppDetail"].Text);
                foreach(Control c in dialog.Controls){
                    if(!dialog.ClientRectangle.Contains(c.Bounds))
                        throw new Exception("App proxy dialog clipped "+c.Name);
                    if(c is Button&&dialog.Controls.Cast<Control>().Any(other=>c!=other&&c.Bounds.IntersectsWith(other.Bounds)))
                        throw new Exception("App proxy button overlaps "+c.Text);
                }
                using(var bitmap=new Bitmap(dialog.Width,dialog.Height)){
                    dialog.DrawToBitmap(bitmap,new Rectangle(Point.Empty,dialog.Size));
                    bitmap.Save(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"app-proxy.png"),System.Drawing.Imaging.ImageFormat.Png);
                }
                dialog.Close();
            }
        }
    }
}
#endif
