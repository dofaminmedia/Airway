using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Text.RegularExpressions;
partial class Airway{
 static string siteHost(string raw){
 string input=raw.Trim();
 if(input.Length==0||input.Contains("\\")||input.Any(char.IsControl))return null;
 Uri u;
 if(!Uri.TryCreate(input.Contains("://")?input:"https://"+input,UriKind.Absolute,out u)||u.UserInfo.Length!=0||(u.Scheme!="https"&&u.Scheme!="http")||u.HostNameType!=UriHostNameType.Dns)return null;
 try{
 string host=new System.Globalization.IdnMapping().GetAscii(u.Host.TrimEnd('.')).ToLowerInvariant();
 if(host.Length>253||!host.Contains(".")||host.Split('.').Any(x=>!Regex.IsMatch(x,@"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")))return null;
 return host;
 }catch(ArgumentException){return null;}
 }
 static void routesTab(bool sites){
 get<FrameworkElement>("SiteRules").Visibility=sites?Visibility.Visible:Visibility.Collapsed;
 get<FrameworkElement>("AppRules").Visibility=sites?Visibility.Collapsed:Visibility.Visible;
 get<Button>("SitesTab").Background=sites?Brushes.Maroon:Brushes.Transparent;
 get<Button>("AppsTab").Background=sites?Brushes.Transparent:Brushes.Maroon;
 }
 static void siteCount(){
 label("SiteCount","Доменов в списке: "+data.sites.Count);
 get<Button>("RemoveSite").IsEnabled=list("SiteList").SelectedIndex>=0;
 }
 static void addSite(){
 var field=box("SiteInput");var host=siteHost(field.Text);
 if(host==null){info("Введи домен или ссылку на сайт, например example.com.");return;}
 if(data.sites.Contains(host)){list("SiteList").SelectedItem=host;info("Этот сайт уже в списке.");return;}
 data.sites.Add(host);list("SiteList").Items.Add(host);list("SiteList").SelectedItem=host;list("SiteList").ScrollIntoView(host);field.Clear();siteCount();info("Добавлен "+host+". Правило применится при подключении VPN.");save();
 }
 static void initSites(){
 foreach(var h in data.sites)list("SiteList").Items.Add(h);
 list("SiteList").SelectionChanged+=(s,e)=>siteCount();
 on("SitesTab",()=>routesTab(true));on("AppsTab",()=>routesTab(false));
 on("AddSite",addSite);
 box("SiteInput").KeyDown+=(s,e)=>{if(e.Key==System.Windows.Input.Key.Enter){e.Handled=true;addSite();}};
 on("RemoveSite",()=>{var h=list("SiteList").SelectedItem as string;if(h==null)return;data.sites.Remove(h);list("SiteList").Items.Remove(h);siteCount();info("Удалён "+h+". Изменение применится при подключении VPN.");save();});
 siteCount();routesTab(true);
 }
}

