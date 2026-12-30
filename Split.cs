using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
partial class Airway{
 static readonly string[] mediaDomains=("youtube.com youtu.be youtube-nocookie.com googlevideo.com ytimg.com youtubei.googleapis.com youtube.googleapis.com youtubeembeddedplayer.googleapis.com youtubekids.com yt3.ggpht.com yt4.ggpht.com wide-youtube.l.google.com youtube-ui.l.google.com ytimg.l.google.com youtubeeducation.com youtubeupload.googleapis.com yt.be discord.com discord.gg discordapp.com discordapp.net discord.media discordcdn.com discordstatus.com discord.gift discord.gifts discord.co discord.app discord.dev discord.design discord.new discord.store discord.status discord-activities.com discordactivities.com discordpartygames.com discordsays.com discordsez.com discordmerch.com discord-attachments-uploads-prd.storage.googleapis.com").Split(' ');
 static void mediaRules(List<object> rules,bool tun){
 if(tun && data.telegramDirect)rules.Add(new{process_name=new[]{"Telegram.exe","TgWsProxy_windows.exe"},outbound="direct"});
 if(!data.media&&data.sites.Count==0)return;
 if(tun){
 if(data.media)rules.Add(new{process_name=new[]{"Discord.exe","DiscordCanary.exe","DiscordPTB.exe","DiscordDevelopment.exe","DiscordSquirrel.exe"},outbound="direct"});
 rules.Add(new{port=new[]{80,443},action="sniff",sniffer=new[]{"tls","http","quic"},timeout="300ms"});
 }
 if(data.sites.Count>0)rules.Add(new{domain=data.sites.ToArray(),domain_suffix=data.sites.Select(x=>"."+x).ToArray(),outbound="direct"});
 if(data.media)rules.Add(new{domain_suffix=mediaDomains,outbound="direct"});
 }
 static bool zap(){
 var ps=Process.GetProcessesByName("winws2");foreach(var p in ps)p.Dispose();return ps.Length>0;}
 static void initSplit(){
 var tg=get<CheckBox>("TgDirect");tg.IsChecked=data.telegramDirect;
 tg.Click+=(s,e)=>{data.telegramDirect=tg.IsChecked==true;save();info(data.telegramDirect?"Telegram и локальный прокси идут вне TUN.":"Telegram следует общим правилам TUN.");};
 var cb=get<CheckBox>("Media");cb.IsChecked=data.media;
 cb.Click+=(s,e)=>{data.media=cb.IsChecked==true;save();info(data.media?"YouTube и Discord пойдут напрямую.":"Исключения отключены. Действуют обычные правила.");};
 on("MediaLink",()=>page(3));on("CloseServices",()=>{page(0);get<Button>("MediaLink").Focus();});
 list("Profiles").SelectionChanged+=(s,e)=>{if(w.IsLoaded&&list("Profiles").SelectedItem!=null){data.profile=(string)list("Profiles").SelectedItem;save();}};
 }
 static void splitUI(){
 get<CheckBox>("TgDirect").IsEnabled=!busy&&vpn==null;
 get<CheckBox>("Media").IsEnabled=!busy&&vpn==null;
 serviceStatus();
 }
 static int routeTest(){ data.sites.Add("sample.example");
 var labs=new List<TcpListener>();Process p=null;
 try{
 for(int i=0;i<3;i++){var l=new TcpListener(IPAddress.Loopback,0);l.Start();labs.Add(l);}
 int[] ports=labs.Select(l=>((IPEndPoint)l.LocalEndpoint).Port).ToArray();labs[0].Stop();
 var rules=new List<object>();mediaRules(rules,false);
 p=run(json(new{inbounds=new[]{new{type="http",listen="127.0.0.1",listen_port=ports[0]}},outbounds=new[]{new{type="socks",tag="direct",server="127.0.0.1",server_port=ports[1]},new{type="socks",tag="vpn",server="127.0.0.1",server_port=ports[2]}},route=new{rules=rules,final="vpn"}}));
 for(int i=0;i<60;i++){try{using(var t=new TcpClient("127.0.0.1",ports[0]))break;}catch{Thread.Sleep(40);}}
 foreach(var h in new[]{"youtube.com","www.youtube.com","r3.googlevideo.com","i.ytimg.com","discord.com","cdn.discordapp.com","voice.discord.media","www.google.com","notyoutube.com","sample.example","www.sample.example","notsample.example","sample.example.example.org","example.org"}){
 int expected=h=="www.google.com"||h=="notyoutube.com"||h=="notsample.example"||h=="sample.example.example.org"||h=="example.org"?2:1;
 using(var t=new TcpClient("127.0.0.1",ports[0])){
 var b=Encoding.ASCII.GetBytes("CONNECT "+h+":443 HTTP/1.1\r\nHost: "+h+":443\r\n\r\n");t.GetStream().Write(b,0,b.Length);
 for(int j=0;j<100&&!labs[1].Pending()&&!labs[2].Pending();j++)Thread.Sleep(10);
 if(!labs[expected].Pending())return 40+expected;
 labs[expected].AcceptTcpClient().Close();}}
 return 0;}finally{kill(p);foreach(var l in labs)l.Stop();}}
}




