using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Web.Script.Serialization;
using System.Windows;
using System.Windows.Controls;
using System.Threading.Tasks;
partial class Airway{
 [System.Runtime.InteropServices.DllImport("user32.dll")]
 static extern bool ShowWindowAsync(IntPtr window,int command);
 [System.Runtime.InteropServices.DllImport("user32.dll")]
 static extern uint GetWindowThreadProcessId(IntPtr window,out uint pid);
 static bool minimizeMediaUI(){
 bool sent=false;
 foreach(var p in Process.GetProcessesByName("winws2"))using(p){
 try{
 if(p.SessionId!=sessionNumber||!String.Equals(p.MainModule.FileName,componentPath(false),StringComparison.OrdinalIgnoreCase))continue;
 var handle=p.MainWindowHandle;uint owner;
 if(handle!=IntPtr.Zero&&GetWindowThreadProcessId(handle,out owner)!=0&&owner==(uint)p.Id)
 sent|=ShowWindowAsync(handle,0);
 }catch(InvalidOperationException){}catch(System.ComponentModel.Win32Exception){}
 }
 return sent;
 }
 static async void settleMediaWindow(){
 for(int i=0;i<16&&!closing;i++){if(minimizeMediaUI())return;await Task.Delay(250);}
 }
 static string componentPath(bool tg){
 return tg?Path.Combine(AppDomain.CurrentDomain.BaseDirectory,@"Telegram\TgWsProxy_windows.exe"):Path.Combine(data.dir,@"bin\winws2.exe");}
 static readonly int sessionNumber=Process.GetCurrentProcess().SessionId;
 static bool runningService(bool tg,bool stopIt=false){
 string path=componentPath(tg); bool found=false;
 foreach(var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(path)))using(p){
 try{if(p.SessionId!=sessionNumber||!String.Equals(p.MainModule.FileName,path,StringComparison.OrdinalIgnoreCase))continue;
 found=true;if(stopIt&&!p.HasExited)p.Kill();}
 catch(InvalidOperationException){}catch(System.ComponentModel.Win32Exception){if(stopIt)throw;}}
 return found;}
 static string digest(string fileName){
 using(var hash=SHA256.Create())using(var stream=File.OpenRead(fileName))return BitConverter.ToString(hash.ComputeHash(stream)).Replace("-","");}
 static string argumentsFor(string name){
 Dictionary<string,string> map;
 using(var r=new StreamReader(typeof(Airway).Assembly.GetManifestResourceStream("services.json")))map=new JavaScriptSerializer().Deserialize<Dictionary<string,string>>(r.ReadToEnd());
 if(name==null||!map.ContainsKey(name))throw new IOException();
 foreach(var pair in map)if(pair.Key.StartsWith("#")&&digest(Path.Combine(data.dir,pair.Key.Substring(1)))!=pair.Value)throw new IOException();
 return map[name];}
 static bool[] changing=new bool[2];
 static void serviceStatus(){
 for(int i=0;i<2;i++){
 bool tg=i==1;var b=get<Button>(tg?"ChatSwitch":"VideoSwitch");
 bool live=runningService(tg);
 string name=tg?"Telegram":"YouTube и Discord";
 string title=changing[i]?"…  "+name:(live?"●  ":"○  ")+name;
 if(!title.Equals(b.Content)){
 b.Content=title;b.IsEnabled=!changing[i];
 b.Background=live?System.Windows.Media.Brushes.MistyRose:System.Windows.Media.Brushes.Transparent;
 b.Foreground=live?System.Windows.Media.Brushes.Black:System.Windows.Media.Brushes.LightGray;
 b.ToolTip=(live?"Выключить ":"Включить ")+name+" · выбор сохранится при следующем запуске";
 }
 if(!tg){label("Zstate",live?"Работает":"Выключено");list("Profiles").IsEnabled=!live&&!changing[i];}
 }}
 static async void setService(bool tg,bool enable){
 int i=tg?1:0;if(changing[i])return;
 changing[i]=true;string title=tg?"Telegram":"YouTube и Discord";
 try{
 serviceStatus();
 string path=componentPath(tg);string profile=list("Profiles").SelectedItem as string;
 if(!enable){runningService(tg,true);}
 else if(!runningService(tg)){
 if(tg){
 if(await Task.Run(()=>digest(path))!="859575CED24C65FADFA189BEF8C75611F3F0A149633E553320434625FA84D67A")throw new IOException();
 if(closing)return;
 Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),"explorer.exe"),"\""+path+"\""){UseShellExecute=false,CreateNoWindow=true}).Dispose();
 }else{
 string args=await Task.Run(()=>argumentsFor(profile));if(closing)return;
 if(zap())throw new IOException();
 using(var p=Process.Start(new ProcessStartInfo(path,args){WorkingDirectory=Path.GetDirectoryName(path),UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden})){
 settleMediaWindow();await Task.Delay(850);if(p.HasExited)throw new IOException();}
 }}
 for(int n=0;n<40&&!closing&&runningService(tg)!=enable;n++)await Task.Delay(200);
 if(closing)return;
 if(runningService(tg)!=enable)throw new IOException();
 if(tg)data.autoChat=enable;else data.autoVideo=enable;
 save();if(tg&&!enable)info("Telegram может потерять связь, пока в нём выбран локальный прокси.");
 else info(title+(enable?" · включено":" · выключено"));
 }catch{if(!closing)info(title+" · не удалось изменить состояние. Проверь файлы компонента и права доступа.");}
 finally{changing[i]=false;if(!closing)serviceStatus();}
 }
 static int serviceCheck(){
 string path=componentPath(false);
 var result=new System.Text.StringBuilder();
 foreach(string f in Directory.GetFiles(data.dir,"general*.bat")){
 var si=new ProcessStartInfo(path,"--dry-run "+argumentsFor(Path.GetFileName(f))){WorkingDirectory=Path.GetDirectoryName(path),UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,RedirectStandardOutput=true};
 using(var p=Process.Start(si)){
 var err=p.StandardError.ReadToEndAsync();var output=p.StandardOutput.ReadToEndAsync();
 if(!p.WaitForExit(6000)){p.Kill();return 5;}
 result.AppendLine(Path.GetFileName(f)+" "+p.ExitCode);
 if(p.ExitCode!=0){result.AppendLine(err.Result+output.Result);break;}
 }}
 File.WriteAllText("profile-check.txt",result.ToString());return 0;}
 static void startServices(){
 if(data.autoVideo&&!runningService(false))setService(false,true);else if(runningService(false))settleMediaWindow();
 if(data.autoChat&&!runningService(true))setService(true,true);}
}





