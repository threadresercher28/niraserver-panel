<?php session_start();
$userAgent=$_SERVER['HTTP_USER_AGENT']??'';$blockedPatterns=['Googlebot','YandexBot','YandexAccessibility','YandexMobileBot','YandexDirectDyn','YandexScreenshotBot','bingbot','Baiduspider','FacebookBot','Twitterbot','Applebot','AhrefsBot','SemrushBot','MJ12bot','DotBot','Slurp','DuckDuckBot','Exabot','Sogou','ia_archiver','rogerbot','GPTBot','ChatGPT-User','Google-Extended','ClaudeBot','Claude-Web','FacebookExternalHit','CCBot','ImagesiftBot','PerplexityBot','Cohere-AI','Amazonbot','Applebot-Extended','nikto','nessus','openvas','wpscan','sqlmap','nmap','Zgrab','masscan','Burp Suite','OWASP','Arachni','Acunetix','Netsparker','Qualys','SiteScanner','SecurityScan','VulnerabilityScan','DirBuster','Gobuster','wfuzz','ffuf','hydra','medusa','selenium','playwright','headless','webdriver','spider','crawler','scanner','scan','security','vulnerability','pentest','penetration'];foreach($blockedPatterns as $pattern){if(stripos($userAgent,$pattern)!==false){http_response_code(403);die('Доступ запрещён.');}}
header('X-Content-Type-Options: nosniff');header('X-Frame-Options: DENY');header('Referrer-Policy: strict-origin-when-cross-origin');
require_once'config.php';
header('Access-Control-Allow-Origin: *');header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');header('Access-Control-Allow-Credentials: true');
if($_SERVER['REQUEST_METHOD']=='OPTIONS'){http_response_code(200);exit();}
if(!isset($_SESSION['admin'])||$_SESSION['admin']!==true){header('Location: index.php');exit;}
if(isset($_GET['logout'])){session_destroy();header('Location: ../index.php');exit;}
try{$pdo=new PDO("mysql:host=".database_server.";dbname=".database_name.";charset=utf8mb4",database_login,database_password,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);}catch(Exception $e){error_log("Database connection error: ".$e->getMessage());exit('Ошибка базы данных. Попробуйте позже.');}
$users=table_users;$streams=table_stream_source;$msg=$err='';
try{$pdo->query("SELECT expires FROM $users LIMIT 1");}catch(Exception $e){$pdo->exec("ALTER TABLE $users ADD COLUMN expires DATE NULL");}
try{$pdo->query("SELECT groups_access FROM $users LIMIT 1");}catch(Exception $e){$pdo->exec("ALTER TABLE $users ADD COLUMN groups_access TEXT NULL");}
try{$pdo->query("SELECT type FROM $streams LIMIT 1");}catch(Exception $e){$pdo->exec("ALTER TABLE $streams ADD COLUMN type VARCHAR(20) DEFAULT 'video'");}
if(empty($_SESSION['csrf_token']))$_SESSION['csrf_token']=bin2hex(random_bytes(32));$token=$_SESSION['csrf_token'];
function v($t){return isset($_SESSION['csrf_token'])&&hash_equals($_SESSION['csrf_token'],$t);}
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES,'UTF-8');}
function j($d){return json_encode($d,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_UNESCAPED_UNICODE)?:'null';}
function gen_id($prefix='ch'){return $prefix.'_'.strtolower(bin2hex(random_bytes(8)));}
function gen_key($len=12){return substr(str_shuffle('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'),0,$len);}
function processMassImport($data,$pdo,$streams,$maxLines=1000){$lines=explode("\n",trim($data));if(count($lines)>$maxLines)throw new Exception("Слишком много строк (максимум $maxLines)");$count=0;foreach($lines as $l){$l=trim($l);if(!$l)continue;$p=explode('|',$l);if(count($p)<2)continue;[$i,$n,$cl,$g,$ic,$u,$type]=array_pad($p,7,'');if(empty($i))$i=gen_id('ch');if(!$n||!$u)continue;$type=in_array($type,['video','radio'])?$type:'video';$s=$pdo->prepare("SELECT 1 FROM $streams WHERE channel_id=?");$s->execute([$i]);if($s->fetch()){$s=$pdo->prepare("UPDATE $streams SET channel_name=?,channel_class=?,channel_group=?,icon_url=?,stream_url=?,type=? WHERE channel_id=?");$s->execute([$n,$cl,$g,$ic,$u,$type,$i]);}else{$s=$pdo->prepare("INSERT INTO $streams (channel_id,channel_name,channel_class,channel_group,icon_url,stream_url,type) VALUES(?,?,?,?,?,?,?)");$s->execute([$i,$n,$cl,$g,$ic,$u,$type]);}$count++;}return$count;}
function refreshCsrfToken(){$_SESSION['csrf_token']=bin2hex(random_bytes(32));return$_SESSION['csrf_token'];}
if($_SERVER['REQUEST_METHOD']=='POST'&&isset($_POST['channel_action'])){if(!isset($_POST['csrf_token'])||!v($_POST['csrf_token'])){$err='Ошибка CSRF';}else{$a=$_POST['channel_action'];try{if($a=='save'){$id=trim($_POST['channel_id']??'');$name=trim($_POST['channel_name']??'');$url=trim($_POST['stream_url']??'');if(empty($id))$id=gen_id('ch');if(!$name||!$url){$err='Обязательные поля';}else{$type=in_array($_POST['type']??'',['video','radio'])?$_POST['type']:'video';$d=[$id,$name,$_POST['channel_class']??'',$_POST['channel_group']??'',$_POST['icon_url']??'',$url,$type];if(!empty($_POST['id'])){$s=$pdo->prepare("UPDATE $streams SET channel_id=?,channel_name=?,channel_class=?,channel_group=?,icon_url=?,stream_url=?,type=? WHERE channel_id=?");$s->execute(array_merge($d,[$_POST['id']]));$msg='Обновлено';}else{$s=$pdo->prepare("INSERT INTO $streams (channel_id,channel_name,channel_class,channel_group,icon_url,stream_url,type) VALUES(?,?,?,?,?,?,?)");$s->execute($d);$msg="Добавлено (ID: $id)";}$token=refreshCsrfToken();}}elseif($a=='delete'){$s=$pdo->prepare("DELETE FROM $streams WHERE channel_id=?");$s->execute([$_POST['id']]);$msg='Удалено';$token=refreshCsrfToken();}elseif($a=='mass_add'){$c=processMassImport($_POST['channels_data'],$pdo,$streams);$msg="Добавлено/Обновлено: $c";$token=refreshCsrfToken();}}catch(Exception $e){error_log("Channel action error: ".$e->getMessage());$err='Ошибка операции';}}}
if($_SERVER['REQUEST_METHOD']=='POST'&&isset($_POST['key_action'])){if(!isset($_POST['csrf_token'])||!v($_POST['csrf_token'])){$err='Ошибка CSRF';}else{$a=$_POST['key_action'];try{if($a=='save'){$k=trim($_POST['access_key']??'');if(empty($k))$k=gen_key(12);$groups_access=isset($_POST['groups_access'])?implode(',',$_POST['groups_access']):'';$expires=!empty($_POST['expires'])?$_POST['expires']:null;if(!empty($_POST['old_key'])&&$_POST['old_key']!=$k){$s=$pdo->prepare("UPDATE $users SET access_key=?,discription=?,status=?,expires=?,groups_access=? WHERE access_key=?");$s->execute([$k,$_POST['discription']??'',$_POST['status'],$expires,$groups_access,$_POST['old_key']]);$msg='Ключ изменён';}elseif(!empty($_POST['edit_key'])){$s=$pdo->prepare("UPDATE $users SET discription=?,status=?,expires=?,groups_access=? WHERE access_key=?");$s->execute([$_POST['discription']??'',$_POST['status'],$expires,$groups_access,$_POST['edit_key']]);$msg='Ключ обновлён';}else{$s=$pdo->prepare("SELECT 1 FROM $users WHERE access_key=?");$s->execute([$k]);if($s->fetch()){$err='Ключ уже существует';}else{$s=$pdo->prepare("INSERT INTO $users(access_key,status,discription,expires,groups_access) VALUES(?,?,?,?,?)");$s->execute([$k,$_POST['status'],$_POST['discription']??'',$expires,$groups_access]);$msg="Ключ добавлен: $k";}}$token=refreshCsrfToken();}elseif($a=='delete'){$s=$pdo->prepare("DELETE FROM $users WHERE access_key=?");$s->execute([$_POST['access_key']]);$msg='Удалено';$token=refreshCsrfToken();}elseif($a=='toggle_status'){$ns=$_POST['status']=='active'?'active':'banned';$s=$pdo->prepare("UPDATE $users SET status=? WHERE access_key=?");$s->execute([$ns,$_POST['access_key']]);$msg=$ns=='active'?'Активирован':'Заблокирован';$token=refreshCsrfToken();}elseif($a=='mass_add'){$c=0;$lines=explode("\n",trim($_POST['keys_data']));if(count($lines)>1000)throw new Exception("Слишком много строк (максимум 1000)");foreach($lines as $l){$l=trim($l);if(!$l)continue;$p=explode('|',$l);$k=trim($p[0]??'');if(empty($k))$k=gen_key(12);$st=trim($p[1]??'active');$st=($st=='active'||$st=='banned')?$st:'active';$d=trim($p[2]??'');$exp=trim($p[3]??'');$exp=!empty($exp)?$exp:null;$gr=trim($p[4]??'');$s=$pdo->prepare("SELECT 1 FROM $users WHERE access_key=?");$s->execute([$k]);if(!$s->fetch()){$s=$pdo->prepare("INSERT INTO $users(access_key,status,discription,expires,groups_access) VALUES(?,?,?,?,?)");$s->execute([$k,$st,$d,$exp,$gr]);$c++;}}$msg="Добавлено: $c";$token=refreshCsrfToken();}}catch(Exception $e){error_log("Key action error: ".$e->getMessage());$err='Ошибка операции';}}}
$sec=isset($_GET['chnl'])&&in_array($_GET['chnl'],['channels','radio','keys','about'])?$_GET['chnl']:'channels';$typeFilter=($sec=='radio')?'radio':(($sec=='channels')?'video':null);
if($typeFilter){$channels=$pdo->prepare("SELECT * FROM $streams WHERE type=? ORDER BY channel_group,channel_name");$channels->execute([$typeFilter]);$channels=$channels->fetchAll();}else{$channels=$pdo->query("SELECT * FROM $streams ORDER BY channel_group,channel_name")->fetchAll();}$totalCh=count($channels);
if($sec=='channels'){$groups=$pdo->query("SELECT DISTINCT channel_group FROM $streams WHERE channel_group!='' AND type='video' ORDER BY channel_group")->fetchAll(PDO::FETCH_COLUMN);}elseif($sec=='radio'){$groups=$pdo->query("SELECT DISTINCT channel_group FROM $streams WHERE channel_group!='' AND type='radio' ORDER BY channel_group")->fetchAll(PDO::FETCH_COLUMN);}else{$groups=$pdo->query("SELECT DISTINCT channel_group FROM $streams WHERE channel_group!='' ORDER BY channel_group")->fetchAll(PDO::FETCH_COLUMN);}
$keys=$pdo->query("SELECT * FROM $users ORDER BY access_key")->fetchAll();$totalKe=count($keys);$activeKeys=count(array_filter($keys,fn($k)=>$k['status']=='active'&&(empty($k['expires'])||$k['expires']>date('Y-m-d'))));$expiredKeys=count(array_filter($keys,fn($k)=>!empty($k['expires'])&&$k['expires']<=date('Y-m-d')));$bannedKeys=count(array_filter($keys,fn($k)=>$k['status']=='banned'));
?><!DOCTYPE html><html lang="ru" class="dark-theme"><head><meta charset="utf-8"><title>Nira Panel</title><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="X-Content-Type-Options" content="nosniff"><meta http-equiv="X-Frame-Options" content="DENY"><meta http-equiv="Referrer-Policy" content="strict-origin-when-cross-origin"><link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css"><style>:root{--bg-primary:#0a0a0f;--bg-secondary:#12121a;--bg-card:#1a1a2e;--bg-hover:#252540;--bg-input:#0f0f1a;--border-color:#2a2a45;--text-primary:#e8e8f0;--text-secondary:#a8a8c0;--text-muted:#6a6a85;--accent:#b8a0ff;--accent-hover:#a080ff;--accent-glow:rgba(184,160,255,0.15);--success:#50c878;--danger:#ff6b6b;--warning:#ffd93d;--radius:12px;--radius-sm:8px;--shadow:0 4px 24px rgba(0,0,0,0.4);--transition:all 0.25s cubic-bezier(0.4,0,0.2,1)}*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;background:var(--bg-primary);color:var(--text-primary);font-size:14px;line-height:1.5;min-height:100vh}::-webkit-scrollbar{width:6px;height:6px}::-webkit-scrollbar-track{background:var(--bg-secondary)}::-webkit-scrollbar-thumb{background:var(--border-color);border-radius:3px}::-webkit-scrollbar-thumb:hover{background:var(--accent)}.sidebar{position:fixed;left:0;top:0;width:230px;height:100%;background:var(--bg-secondary);border-right:1px solid var(--border-color);display:flex;flex-direction:column;z-index:1000;overflow-y:auto;transition:transform .3s}.sidebar .logo{padding:20px 20px 16px;font-size:1.3rem;font-weight:700;text-align:center;border-bottom:1px solid var(--border-color);background:linear-gradient(135deg,var(--accent),#8a7af0);-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:-.5px}.sidebar .logo i{-webkit-text-fill-color:var(--accent);margin-right:10px}.menu{flex:1;padding:16px 12px}.menu-item{display:flex;align-items:center;gap:12px;padding:10px 16px;color:var(--text-secondary);text-decoration:none;margin:2px 0;border-radius:var(--radius-sm);transition:var(--transition);font-weight:500;font-size:.9rem;position:relative}.menu-item i{width:20px;font-size:1rem;text-align:center}.menu-item:hover{background:var(--bg-hover);color:var(--text-primary)}.menu-item.active{background:var(--accent);color:#0a0a0f;box-shadow:0 4px 16px var(--accent-glow)}.menu-item.active i{color:#0a0a0f}.sidebar-actions{padding:16px;border-top:1px solid var(--border-color)}.logout-btn{display:flex;justify-content:center;align-items:center;gap:8px;padding:10px;background:rgba(255,107,107,.15);border:1px solid rgba(255,107,107,.3);border-radius:var(--radius-sm);color:var(--danger);text-decoration:none;font-weight:600;font-size:.85rem;transition:var(--transition)}.logout-btn:hover{background:rgba(255,107,107,.25);border-color:var(--danger)}.main-content{margin-left:230px;min-height:100vh}.header{background:rgba(18,18,26,.9);backdrop-filter:blur(12px);border-bottom:1px solid var(--border-color);padding:12px 24px;display:flex;justify-content:space-between;align-items:center;position:sticky;top:0;z-index:100;flex-wrap:wrap;gap:8px}.header-left{display:flex;align-items:center;gap:14px}.sidebar-toggle{display:none;background:var(--bg-card);border:1px solid var(--border-color);color:var(--text-primary);padding:6px 12px;border-radius:var(--radius-sm);cursor:pointer;font-size:1rem;transition:var(--transition)}.sidebar-toggle:hover{background:var(--bg-hover)}.header h1{font-size:1.1rem;font-weight:600;color:var(--text-primary)}.header h1 i{margin-right:10px;color:var(--accent)}.header-right{display:flex;gap:8px;flex-wrap:wrap}.header-action-btn{background:var(--accent);border:none;padding:8px 16px;border-radius:var(--radius-sm);color:#0a0a0f;cursor:pointer;font-size:.8rem;font-weight:600;display:inline-flex;align-items:center;gap:8px;transition:var(--transition)}.header-action-btn:hover{background:var(--accent-hover);transform:translateY(-1px);box-shadow:0 4px 16px var(--accent-glow)}.content{padding:20px 24px;background:var(--bg-primary)}.message-error,.message-success{padding:12px 20px;border-radius:var(--radius-sm);margin-bottom:16px;display:flex;justify-content:space-between;align-items:center;font-weight:500;font-size:.9rem;animation:.3s slideDown}@keyframes slideDown{from{opacity:0;transform:translateY(-10px)}to{opacity:1;transform:translateY(0)}}.message-success{background:rgba(80,200,120,.12);border:1px solid rgba(80,200,120,.25);color:var(--success)}.message-error{background:rgba(255,107,107,.12);border:1px solid rgba(255,107,107,.25);color:var(--danger)}.search-bar{display:flex;gap:12px;margin-bottom:20px;flex-wrap:wrap}.search-input{flex:1;background:var(--bg-input);border:1px solid var(--border-color);border-radius:var(--radius-sm);padding:10px 16px;font-size:.9rem;transition:var(--transition);color:var(--text-primary);min-width:180px}.search-input:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-glow)}.search-input::placeholder{color:var(--text-muted)}.search-input[style*="width:auto"]{width:auto!important;min-width:140px}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:20px}.stat-card{background:var(--bg-card);border-radius:var(--radius);padding:16px 20px;text-align:center;border:1px solid var(--border-color);transition:var(--transition)}.stat-card:hover{transform:translateY(-2px);border-color:var(--accent);box-shadow:var(--shadow)}.stat-card .val{font-size:1.6rem;font-weight:700;background:linear-gradient(135deg,var(--accent),#8a7af0);-webkit-background-clip:text;-webkit-text-fill-color:transparent;line-height:1.2}.stat-card .label{font-size:.65rem;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted);margin-top:4px;font-weight:600}.table-wrap{background:var(--bg-card);border-radius:var(--radius);border:1px solid var(--border-color);overflow:hidden;margin-bottom:16px}table{width:100%;border-collapse:collapse;min-width:550px}th{text-align:left;padding:12px 16px;font-size:.65rem;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted);border-bottom:2px solid var(--border-color);background:var(--bg-secondary)}td{padding:12px 16px;border-bottom:1px solid var(--border-color);vertical-align:middle;font-size:.85rem;color:var(--text-secondary)}tr:hover td{background:var(--bg-hover)}tr:last-child td{border-bottom:none}.ch-info{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.ch-icon{width:36px;height:36px;background:var(--bg-input);border-radius:var(--radius-sm);display:flex;align-items:center;justify-content:center;flex-shrink:0;overflow:hidden;border:1px solid var(--border-color)}.ch-icon img{width:100%;height:100%;object-fit:cover}.ch-icon i{font-size:1rem;color:var(--text-muted)}.channel-name{font-weight:600;color:var(--text-primary)}.channel-id{font-family:'JetBrains Mono',monospace;font-size:.6rem;color:var(--text-muted);margin-top:1px}.channel-group-badge{display:inline-block;padding:3px 12px;background:var(--bg-input);border:1px solid var(--border-color);border-radius:20px;font-size:.65rem;font-weight:500;color:var(--text-secondary)}.status{padding:3px 12px;border-radius:20px;font-size:.65rem;font-weight:600;display:inline-block}.status-active{background:rgba(80,200,120,.15);color:var(--success)}.status-banned{background:rgba(255,107,107,.15);color:var(--danger)}.status-expired{background:rgba(255,217,61,.15);color:var(--warning)}.groups-badge{display:inline-block;background:var(--bg-input);padding:2px 10px;border-radius:12px;font-size:.6rem;margin:2px;white-space:nowrap;color:var(--text-secondary);border:1px solid var(--border-color)}.action-buttons{display:flex;gap:6px;flex-wrap:wrap}.btn-sm{background:var(--bg-input);border:1px solid var(--border-color);padding:5px 12px;border-radius:var(--radius-sm);color:var(--text-secondary);cursor:pointer;font-size:.7rem;font-weight:500;display:inline-flex;align-items:center;gap:6px;transition:var(--transition)}.btn-sm:hover{background:var(--bg-hover);border-color:var(--accent);color:var(--text-primary)}.btn-sm i{font-size:.8rem}.btn-sm.danger:hover{border-color:var(--danger);color:var(--danger)}.btn-sm.success:hover{border-color:var(--success);color:var(--success)}.modal{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,.75);backdrop-filter:blur(8px);z-index:2000;align-items:center;justify-content:center;animation:.25s fadeIn}@keyframes fadeIn{from{opacity:0}to{opacity:1}}.modal.active{display:flex}.modal-content{background:var(--bg-secondary);border-radius:var(--radius);width:92%;max-width:520px;max-height:85vh;overflow-y:auto;border:1px solid var(--border-color);box-shadow:0 24px 48px rgba(0,0,0,.6);animation:.3s modalSlide}@keyframes modalSlide{from{transform:scale(.95) translateY(20px);opacity:0}to{transform:scale(1) translateY(0);opacity:1}}.modal-header{padding:18px 24px;border-bottom:1px solid var(--border-color);display:flex;justify-content:space-between;align-items:center;position:sticky;top:0;background:var(--bg-secondary);border-radius:var(--radius) var(--radius) 0 0}.modal-header h3{font-size:1.1rem;font-weight:600;color:var(--text-primary)}.modal-header h3 i{color:var(--accent);margin-right:10px}.modal-body{padding:24px}.modal-footer{padding:16px 24px;border-top:1px solid var(--border-color);display:flex;justify-content:flex-end;gap:10px;position:sticky;bottom:0;background:var(--bg-secondary);border-radius:0 0 var(--radius) var(--radius)}.form-group{margin-bottom:16px}.form-group label{display:block;margin-bottom:6px;font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted)}.form-control{width:100%;background:var(--bg-input);border:1px solid var(--border-color);border-radius:var(--radius-sm);padding:10px 14px;font-size:.9rem;transition:var(--transition);color:var(--text-primary)}.form-control:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-glow)}textarea.form-control{resize:vertical;min-height:80px;font-family:'JetBrains Mono',monospace;font-size:.8rem}.checkbox-group{display:flex;flex-wrap:wrap;gap:8px;margin-top:6px;max-height:160px;overflow-y:auto;padding:12px;background:var(--bg-input);border-radius:var(--radius-sm);border:1px solid var(--border-color)}.checkbox-item{display:flex;align-items:center;gap:8px;background:var(--bg-secondary);padding:6px 14px;border-radius:var(--radius-sm);cursor:pointer;border:1px solid var(--border-color);transition:var(--transition);font-size:.85rem;color:var(--text-secondary)}.checkbox-item:hover{background:var(--bg-hover);border-color:var(--accent)}.checkbox-item input{cursor:pointer;accent-color:var(--accent)}.btn{padding:10px 24px;border-radius:var(--radius-sm);font-size:.85rem;font-weight:600;cursor:pointer;border:none;transition:var(--transition)}.btn-primary{background:var(--accent);color:#0a0a0f}.btn-primary:hover{background:var(--accent-hover);box-shadow:0 4px 16px var(--accent-glow)}.btn-secondary{background:var(--bg-input);color:var(--text-secondary);border:1px solid var(--border-color)}.btn-secondary:hover{background:var(--bg-hover);color:var(--text-primary)}hr{margin:16px 0;border:none;border-top:1px solid var(--border-color)}code{background:var(--bg-input);padding:2px 10px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:.75rem;color:var(--accent);border:1px solid var(--border-color)}.auto-badge{font-size:.55rem;background:var(--accent);padding:2px 12px;border-radius:20px;margin-left:10px;color:#0a0a0f;font-weight:600}.empty-state{text-align:center;padding:48px 20px;color:var(--text-muted)}.empty-state i{font-size:3rem;margin-bottom:16px;color:var(--border-color)}.empty-state p{font-size:.95rem}.about-section{background:var(--bg-card);border-radius:var(--radius);padding:24px 28px;border:1px solid var(--border-color);margin-top:16px}.about-header{display:flex;align-items:center;gap:16px;padding-bottom:20px;border-bottom:1px solid var(--border-color);margin-bottom:24px}.about-header i{font-size:2rem;color:var(--accent);width:48px;height:48px;background:var(--bg-input);border-radius:var(--radius-sm);display:flex;align-items:center;justify-content:center;border:1px solid var(--border-color)}.about-header h3{font-size:1.2rem;font-weight:600;color:var(--text-primary);margin:0 0 2px}.about-header p{font-size:.85rem;color:var(--text-muted)}.about-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:20px}.about-card{display:flex;align-items:center;gap:14px;padding:14px 18px;background:var(--bg-input);border-radius:var(--radius-sm);border:1px solid var(--border-color);transition:var(--transition)}.about-card:hover{background:var(--bg-hover);border-color:var(--accent)}.about-card-icon{width:36px;height:36px;background:var(--bg-secondary);border-radius:var(--radius-sm);display:flex;align-items:center;justify-content:center;color:var(--accent);font-size:1rem;border:1px solid var(--border-color)}.about-card-label{font-size:.55rem;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted);font-weight:600}.about-card-value{font-size:1rem;font-weight:700;color:var(--text-primary);margin-top:1px}.about-footer{padding-top:16px;border-top:1px solid var(--border-color);text-align:center;font-size:.75rem;color:var(--text-muted)}@media(max-width:768px){.sidebar{transform:translateX(-100%);width:260px}.sidebar.open{transform:translateX(0)}.main-content{margin-left:0}.sidebar-toggle{display:block}.stats{grid-template-columns:repeat(2,1fr);gap:10px}.header{flex-direction:column;align-items:stretch;padding:12px 16px}.header-left{justify-content:space-between;width:100%}.header-right{width:100%;justify-content:stretch}.header-action-btn{flex:1;justify-content:center;font-size:.7rem;padding:8px 10px}.search-bar{flex-direction:column}.search-input[style*="width:auto"]{width:100%!important}.content{padding:12px 16px}td{padding:10px 12px;font-size:.8rem}.btn-sm{padding:4px 10px;font-size:.6rem}.modal-content{width:95%;margin:10px}.checkbox-group{max-height:100px}.about-grid{grid-template-columns:1fr 1fr}}@media(max-width:480px){.stats{grid-template-columns:1fr 1fr;gap:8px}.stat-card{padding:12px}.stat-card .val{font-size:1.2rem}.about-grid{grid-template-columns:1fr}.modal-body{padding:16px}}</style></head><body><div class="sidebar" id="sidebar"><div class="logo"><i class="fas fa-tv"></i> Nira Panel</div><div class="menu"><a href="?chnl=channels" class="menu-item <?=$sec=='channels'?'active':''?>"><i class="fas fa-video"></i> Каналы</a><a href="?chnl=radio" class="menu-item <?=$sec=='radio'?'active':''?>"><i class="fas fa-music"></i> Радио</a><a href="?chnl=keys" class="menu-item <?=$sec=='keys'?'active':''?>"><i class="fas fa-key"></i> Ключи</a><a href="?chnl=about" class="menu-item <?=$sec=='about'?'active':''?>"><i class="fas fa-info-circle"></i> О системе</a></div><div class="sidebar-actions"><a href="?logout=1" class="logout-btn" onclick="return confirm('Выйти?')"><i class="fas fa-sign-out-alt"></i> Выход</a></div></div><div class="main-content"><div class="header"><div class="header-left"><button class="sidebar-toggle" id="sidebarToggle"><i class="fas fa-bars"></i></button><h1><i class="fas fa-<?=$sec=='channels'?'video':($sec=='radio'?'music':($sec=='keys'?'key':'info-circle'))?>"></i> <?=$sec=='channels'?'Телеканалы':($sec=='radio'?'Радиостанции':($sec=='keys'?'Ключи':'О системе'))?></h1></div><div class="header-right"><?php if($sec=='channels'||$sec=='radio'):?><button class="header-action-btn" onclick="openChannelModal()"><i class="fas fa-plus"></i> Добавить</button><button class="header-action-btn" onclick="openMassChannelModal()"><i class="fas fa-upload"></i> Импорт</button><?php elseif($sec=='keys'):?><button class="header-action-btn" onclick="openKeyModal()"><i class="fas fa-plus"></i> Добавить</button><button class="header-action-btn" onclick="openMassKeyModal()"><i class="fas fa-layer-group"></i> Массово</button><?php endif;?></div></div><div class="content"><?php if($msg):?><div class="message-success"><span><i class="fas fa-check-circle"></i> <?=h($msg)?></span><button onclick="this.parentElement.remove()" style="background:0;border:0;color:inherit;cursor:pointer">&times;</button></div><?php endif;?><?php if($err):?><div class="message-error"><span><i class="fas fa-exclamation-triangle"></i> <?=h($err)?></span><button onclick="this.parentElement.remove()" style="background:0;border:0;color:inherit;cursor:pointer">&times;</button></div><?php endif;?><?php if($sec=='channels'||$sec=='radio'):?><div class="search-bar"><label for="searchChannels" class="sr-only" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);border:0;">Поиск каналов</label><input type="text" id="searchChannels" class="search-input" placeholder="🔍 Поиск каналов..." aria-label="Поиск каналов"><label for="groupFilter" class="sr-only" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);border:0;">Фильтр по группе</label><select id="groupFilter" class="search-input" style="width:auto;min-width:140px" aria-label="Фильтр по группе"><option value="">Все группы</option><?php foreach($groups as $g):?><option value="<?=h($g)?>"><?=h($g)?></option><?php endforeach;?></select></div><div class="stats"><div class="stat-card"><div class="val"><?=$totalCh?></div><div class="label">Всего</div></div><div class="stat-card"><div class="val"><?=count($groups)?></div><div class="label">Групп</div></div></div><div class="table-wrap"><table><thead><tr><th>Название</th><th>Группа</th><th>Действия</th></tr></thead><tbody id="channelsTableBody"><?php if(empty($channels)):?><tr><td colspan="3"><div class="empty-state"><i class="fas fa-<?=$sec=='radio'?'music':'tv'?>"></i><p>Нет записей. Добавьте первую</p></div></td></tr><?php else: foreach($channels as $c):?><tr data-group="<?=h($c['channel_group'])?>" data-name="<?=h($c['channel_name'])?>" data-id="<?=h($c['channel_id'])?>"><td><div class="ch-info"><div class="ch-icon"><?php if($c['icon_url']):?><img src="<?=h($c['icon_url'])?>" alt="<?=h($c['channel_name'])?>" onerror="this.style.display='none';this.nextElementSibling.style.display='block';"><i class="fas fa-<?=$sec=='radio'?'music':'tv'?>" style="display:none" aria-hidden="true"></i><?php else:?><i class="fas fa-<?=$sec=='radio'?'music':'tv'?>" aria-hidden="true"></i><?php endif;?></div><div><div class="channel-name"><?=h($c['channel_name'])?></div><div class="channel-id"><?=h($c['channel_id'])?></div></div></div></td><td><?php if($c['channel_group']):?><span class="channel-group-badge"><i class="fas fa-folder" aria-hidden="true"></i> <?=h($c['channel_group'])?></span><?php else:?>—<?php endif;?></td><td><div class="action-buttons"><button class="btn-sm" onclick='openChannelModal(<?=j($c)?>)' aria-label="Редактировать <?=h($c['channel_name'])?>"><i class="fas fa-edit" aria-hidden="true"></i></button><form method="POST" style="display:inline" onsubmit="return confirm('Удалить «<?=h($c['channel_name'])?>»?')"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="channel_action" value="delete"><input type="hidden" name="id" value="<?=h($c['channel_id'])?>"><button class="btn-sm danger" aria-label="Удалить <?=h($c['channel_name'])?>"><i class="fas fa-trash" aria-hidden="true"></i></button></form></div></td></tr><?php endforeach; endif;?></tbody></table></div><?php elseif($sec=='keys'):?><div class="search-bar"><label for="searchKeys" class="sr-only" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);border:0;">Поиск по ключу или описанию</label><input type="text" id="searchKeys" class="search-input" placeholder="🔍 Поиск по ключу или описанию..." aria-label="Поиск по ключу или описанию"></div><div class="stats"><div class="stat-card"><div class="val"><?=$totalKe?></div><div class="label">Всего</div></div><div class="stat-card"><div class="val"><?=$activeKeys?></div><div class="label">Активных</div></div><div class="stat-card"><div class="val"><?=$bannedKeys?></div><div class="label">Заблок.</div></div><div class="stat-card"><div class="val"><?=$expiredKeys?></div><div class="label">Просроч.</div></div></div><div class="table-wrap"><table><thead><tr><th>Ключ</th><th>Описание</th><th>Статус</th><th>До</th><th>Доступные группы</th><th>Действия</th></tr></thead><tbody id="keysTableBody"><?php if(empty($keys)):?><tr><td colspan="6"><div class="empty-state"><i class="fas fa-key"></i><p>Нет ключей. Добавьте первый ключ</p></div></td></tr><?php else: foreach($keys as $k):$isExpired=!empty($k['expires'])&&$k['expires']<date('Y-m-d');$statusClass=$k['status']=='active'?($isExpired?'status-expired':'status-active'):'status-banned';$statusText=$k['status']=='active'?($isExpired?'Просрочен':'Активен'):'Заблокирован';$groupsList=explode(',',$k['groups_access']??'');?><tr><td><code><?=h($k['access_key'])?></code></td><td><?=h($k['discription']??'—')?></td><td><span class="status <?=$statusClass?>"><?=$statusText?></span></td><td><?=h($k['expires']??'∞')?></td><td><?php if(empty($groupsList[0])):?>🌍 Все группы<?php else: foreach($groupsList as $g): if($g):?><span class="groups-badge"><?=h($g)?></span><?php endif; endforeach; endif?></td><td><div class="action-buttons"><button class="btn-sm" onclick="copyToClipboard('<?=h($k['access_key'])?>')" aria-label="Копировать ключ"><i class="fas fa-copy" aria-hidden="true"></i></button><button class="btn-sm" onclick='openKeyModal(<?=j($k)?>)' aria-label="Редактировать ключ"><i class="fas fa-edit" aria-hidden="true"></i></button><?php if($k['status']=='active' && !$isExpired):?><form method="POST" style="display:inline"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="toggle_status"><input type="hidden" name="access_key" value="<?=h($k['access_key'])?>"><input type="hidden" name="status" value="banned"><button class="btn-sm danger" aria-label="Заблокировать ключ"><i class="fas fa-ban" aria-hidden="true"></i></button></form><?php elseif($k['status']=='banned'):?><form method="POST" style="display:inline"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="toggle_status"><input type="hidden" name="access_key" value="<?=h($k['access_key'])?>"><input type="hidden" name="status" value="active"><button class="btn-sm success" aria-label="Активировать ключ"><i class="fas fa-check" aria-hidden="true"></i></button></form><?php endif;?><form method="POST" style="display:inline" onsubmit="return confirm('Удалить ключ?')"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="delete"><input type="hidden" name="access_key" value="<?=h($k['access_key'])?>"><button class="btn-sm danger" aria-label="Удалить ключ"><i class="fas fa-trash" aria-hidden="true"></i></button></form></div></td></tr><?php endforeach; endif;?></tbody></table></div><?php else:?><div class="about-section"><div class="about-header"><i class="fas fa-info-circle" aria-hidden="true"></i><div><h3>О системе Nira Panel</h3><p>Панель управления для IPTV / радио сервера</p></div></div><div class="about-grid"><div class="about-card"><div class="about-card-icon"><i class="fas fa-code" aria-hidden="true"></i></div><div><div class="about-card-label">Версия</div><div class="about-card-value">2.0</div></div></div><div class="about-card"><div class="about-card-icon"><i class="fas fa-video" aria-hidden="true"></i></div><div><div class="about-card-label">Каналы</div><div class="about-card-value"><?=count($pdo->query("SELECT 1 FROM $streams WHERE type='video'")->fetchAll())?></div></div></div><div class="about-card"><div class="about-card-icon"><i class="fas fa-music" aria-hidden="true"></i></div><div><div class="about-card-label">Радио</div><div class="about-card-value"><?=count($pdo->query("SELECT 1 FROM $streams WHERE type='radio'")->fetchAll())?></div></div></div><div class="about-card"><div class="about-card-icon"><i class="fas fa-key" aria-hidden="true"></i></div><div><div class="about-card-label">Ключи</div><div class="about-card-value"><?=$totalKe?></div></div></div><div class="about-card"><div class="about-card-icon"><i class="fab fa-php" aria-hidden="true"></i></div><div><div class="about-card-label">PHP</div><div class="about-card-value"><?=phpversion()?></div></div></div><div class="about-card"><div class="about-card-icon"><i class="fas fa-database" aria-hidden="true"></i></div><div><div class="about-card-label">База данных</div><div class="about-card-value">MySQL</div></div></div></div><div class="about-footer"><i class="fas fa-copyright" aria-hidden="true"></i> 2026 Nira Panel</div></div><?php endif;?></div></div><div id="channelModal" class="modal"><div class="modal-content"><div class="modal-header"><h3><i class="fas fa-<?=$sec=='radio'?'music':'tv'?>" aria-hidden="true"></i> <span id="channelModalTitle">Добавить</span><span class="auto-badge">ID авто</span></h3><button class="btn btn-secondary" onclick="closeModal('channelModal')" aria-label="Закрыть">&times;</button></div><form method="POST"><div class="modal-body"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="channel_action" value="save"><input type="hidden" name="id" id="channelId"><div class="form-group"><label for="channel_id">ID</label><input type="text" class="form-control" name="channel_id" id="channel_id" placeholder="Оставьте пустым"></div><div class="form-group"><label for="channel_name">Название *</label><input type="text" class="form-control" name="channel_name" id="channel_name" required></div><div class="form-group"><label for="channel_group">Группа</label><input type="text" class="form-control" name="channel_group" id="channel_group" list="groupsList"><datalist id="groupsList"><?php foreach($groups as $g):?><option value="<?=h($g)?>"><?php endforeach;?></datalist></div><div class="form-group"><label for="icon_url">Иконка URL</label><input type="text" class="form-control" name="icon_url" id="icon_url" placeholder="https://..."></div><div class="form-group"><label for="stream_url">Поток URL *</label><input type="text" class="form-control" name="stream_url" id="stream_url" required></div><div class="form-group"><label for="channel_type">Тип</label><select class="form-control" name="type" id="channel_type"><option value="video">Видео</option><option value="radio">Радио</option></select></div></div><div class="modal-footer"><button type="button" class="btn btn-secondary" onclick="closeModal('channelModal')">Отмена</button><button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> Сохранить</button></div></form></div></div><div id="massChannelModal" class="modal"><div class="modal-content"><div class="modal-header"><h3><i class="fas fa-upload" aria-hidden="true"></i> Импорт</h3><button class="btn btn-secondary" onclick="closeModal('massChannelModal')" aria-label="Закрыть">&times;</button></div><form method="POST" id="massChannelForm"><div class="modal-body"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="channel_action" value="mass_add"><input type="hidden" name="channels_data" id="channels_data"><div class="form-group"><label for="m3uFile">M3U файл</label><input type="file" id="m3uFile" class="form-control" accept=".m3u,.m3u8" style="padding:8px"><button type="button" class="btn btn-primary" id="parseM3UBtn" style="margin-top:10px;width:100%"><i class="fas fa-code" aria-hidden="true"></i> Парсить</button></div><hr><div class="form-group"><label for="channels_data_display">Данные (ID|Название|Класс|Группа|Иконка|URL|тип)</label><textarea class="form-control" id="channels_data_display" rows="6" placeholder="|Первый||Новости|https://...|http://...|video"></textarea><small style="color:var(--text-muted);display:block;margin-top:6px">ID опционален, тип: video/radio</small></div></div><div class="modal-footer"><button type="button" class="btn btn-secondary" onclick="closeModal('massChannelModal')">Отмена</button><button type="submit" class="btn btn-primary"><i class="fas fa-upload" aria-hidden="true"></i> Импорт</button></div></form></div></div><div id="keyModal" class="modal"><div class="modal-content"><div class="modal-header"><h3><i class="fas fa-key" aria-hidden="true"></i> <span id="keyModalTitle">Добавить ключ</span><span class="auto-badge">Авто</span></h3><button class="btn btn-secondary" onclick="closeModal('keyModal')" aria-label="Закрыть">&times;</button></div><form method="POST"><div class="modal-body"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="save"><input type="hidden" name="edit_key" id="edit_key"><input type="hidden" name="old_key" id="old_key"><div class="form-group"><label for="access_key">Ключ</label><input type="text" class="form-control" name="access_key" id="access_key" placeholder="Оставьте пустым"></div><div class="form-group"><label for="discription">Описание</label><input type="text" class="form-control" name="discription" id="discription" placeholder="Клиент"></div><div class="form-group"><label for="expires">Действителен до</label><input type="date" class="form-control" name="expires" id="expires"></div><div class="form-group"><label>Доступные группы</label><div class="checkbox-group" id="groupsCheckbox" role="group" aria-label="Доступные группы"><?php foreach($groups as $g):?><label class="checkbox-item"><input type="checkbox" name="groups_access[]" value="<?=h($g)?>"> <?=h($g)?></label><?php endforeach;?><label class="checkbox-item"><input type="checkbox" id="allGroupsCheckbox"> 🌍 Все</label></div><small style="color:var(--text-muted);display:block;margin-top:6px">Пусто – все группы</small></div><div class="form-group"><label for="key_status">Статус</label><select class="form-control" name="status" id="key_status"><option value="active">Активен</option><option value="banned">Заблокирован</option></select></div></div><div class="modal-footer"><button type="button" class="btn btn-secondary" onclick="closeModal('keyModal')">Отмена</button><button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> Сохранить</button></div></form></div></div><div id="massKeyModal" class="modal"><div class="modal-content"><div class="modal-header"><h3><i class="fas fa-layer-group" aria-hidden="true"></i> Массовое добавление</h3><button class="btn btn-secondary" onclick="closeModal('massKeyModal')" aria-label="Закрыть">&times;</button></div><form method="POST"><div class="modal-body"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="mass_add"><div class="form-group"><label for="keys_data">Формат: ключ|статус|описание|дата|группы</label><textarea class="form-control" name="keys_data" id="keys_data" rows="8" placeholder="|active|Клиент|2025-12-31|Спорт,Новости"></textarea><small style="color:var(--text-muted);display:block;margin-top:6px">Ключ опционален, статус active/banned</small></div></div><div class="modal-footer"><button type="button" class="btn btn-secondary" onclick="closeModal('massKeyModal')">Отмена</button><button type="submit" class="btn btn-primary"><i class="fas fa-plus-circle" aria-hidden="true"></i> Добавить</button></div></form></div></div><script>
function openChannelModal(c) {
    let m = document.getElementById('channelModal');
    if (c) {
        document.getElementById('channelModalTitle').innerText = 'Редактировать';
        document.getElementById('channelId').value = c.channel_id;
        document.getElementById('channel_id').value = c.channel_id;
        document.getElementById('channel_name').value = c.channel_name;
        document.getElementById('channel_group').value = c.channel_group || '';
        document.getElementById('icon_url').value = c.icon_url || '';
        document.getElementById('stream_url').value = c.stream_url;
        document.getElementById('channel_type').value = c.type || 'video';
    } else {
        document.getElementById('channelModalTitle').innerText = 'Добавить';
        document.querySelector('#channelModal form')?.reset();
        document.getElementById('channel_type').value = '<?=$sec=='radio'?'radio':'video'?>';
    }
    m.classList.add('active');
}
function openMassChannelModal() { document.getElementById('massChannelModal').classList.add('active'); }
function openKeyModal(k) {
    let m = document.getElementById('keyModal');
    if (k) {
        document.getElementById('keyModalTitle').innerText = 'Редактировать ключ';
        document.getElementById('edit_key').value = k.access_key;
        document.getElementById('old_key').value = k.access_key;
        document.getElementById('access_key').value = k.access_key;
        document.getElementById('discription').value = k.discription || '';
        document.getElementById('expires').value = k.expires || '';
        document.getElementById('key_status').value = k.status;
        let groups = k.groups_access ? k.groups_access.split(',') : [];
        document.querySelectorAll('input[name="groups_access[]"]').forEach(cb => {
            cb.checked = groups.includes(cb.value);
        });
    } else {
        document.getElementById('keyModalTitle').innerText = 'Добавить ключ';
        document.querySelector('#keyModal form')?.reset();
        document.getElementById('key_status').value = 'active';
    }
    m.classList.add('active');
}
function openMassKeyModal() { document.getElementById('massKeyModal').classList.add('active'); }
function closeModal(id) { document.getElementById(id).classList.remove('active'); }
function filterChannels() {
    let s = document.getElementById('searchChannels')?.value.toLowerCase() || '';
    let g = document.getElementById('groupFilter')?.value || '';
    document.querySelectorAll('#channelsTableBody tr').forEach(r => {
        let name = (r.getAttribute('data-name') || '').toLowerCase();
        let id = (r.getAttribute('data-id') || '').toLowerCase();
        let group = r.getAttribute('data-group') || '';
    let show = !((s && !name.includes(s) && !id.includes(s)) || (g && group !== g));
    r.style.display = show ? '' : 'none';
    });
}
function filterKeys() {
    let s = document.getElementById('searchKeys')?.value.toLowerCase() || '';
    document.querySelectorAll('#keysTableBody tr').forEach(r => {
        let key = r.querySelector('td:first-child')?.innerText.toLowerCase() || '';
    let desc = r.querySelector('td:nth-child(2)')?.innerText.toLowerCase() || '';
    r.style.display = (!s || key.includes(s) || desc.includes(s)) ? '' : 'none';
    });
}
function copyToClipboard(text) {
    navigator.clipboard.writeText(text).then(() => alert('✅ Скопировано: ' + text))
    .catch(() => prompt('Нажмите Ctrl+C:', text));
}
function parseM3U(data) {
    let lines = data.split(/\r?\n/), channels = [];
    for (let i = 0; i < lines.length; i++) {
        let line = lines[i].trim();
        if (line.startsWith('#EXTINF')) {
            let name = '', group = '', icon = '', ext = line.substring(7);
            let gm = ext.match(/group-title="([^"]*)"/);
            if (gm) group = gm[1];
            let lm = ext.match(/tvg-logo="([^"]*)"/);
            if (lm) icon = lm[1];
            let comma = ext.lastIndexOf(',');
            name = comma !== -1 ? ext.substring(comma + 1).trim() : 'Unknown';
            i++;
            while (i < lines.length && lines[i].trim() === '') i++;
            if (i < lines.length) {
                let url = lines[i].trim();
                if (url && !url.startsWith('#')) {
                    channels.push({ channel_id: '', channel_name: name, channel_class: '', channel_group: group, icon_url: icon, stream_url: url, type: 'video' });
                }
            }
        }
    }
    return channels;
}
document.getElementById('parseM3UBtn')?.addEventListener('click', () => {
    let fileInput = document.getElementById('m3uFile');
    if (!fileInput.files.length) return alert('Выберите M3U файл');
    let reader = new FileReader();
    reader.onload = function(e) {
        let channels = parseM3U(e.target.result);
        if (!channels.length) return alert('Не удалось распознать каналы');
        let lines = channels.map(c => `|${c.channel_name}||${c.channel_group}|${c.icon_url}|${c.stream_url}|video`);
        document.getElementById('channels_data_display').value = lines.join('\n');
        document.getElementById('channels_data').value = lines.join('\n');
        alert('✅ Распознано: ' + channels.length);
    };
    reader.readAsText(fileInput.files[0], 'UTF-8');
});
document.getElementById('massChannelForm')?.addEventListener('submit', function(e) {
    document.getElementById('channels_data').value = document.getElementById('channels_data_display').value;
});
document.getElementById('allGroupsCheckbox')?.addEventListener('change', function(e) {
    document.querySelectorAll('input[name="groups_access[]"]').forEach(cb => cb.checked = e.target.checked);
});
document.querySelectorAll('input[name="groups_access[]"]').forEach(cb => {
    cb.addEventListener('change', function() {
        let all = document.getElementById('allGroupsCheckbox');
        if (all) all.checked = [...document.querySelectorAll('input[name="groups_access[]"]')].every(c => c.checked);
    });
});
document.getElementById('searchChannels')?.addEventListener('input', filterChannels);
document.getElementById('groupFilter')?.addEventListener('change', filterChannels);
document.getElementById('searchKeys')?.addEventListener('input', filterKeys);
window.onclick = e => { if (e.target.classList.contains('modal')) e.target.classList.remove('active'); };
document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
        document.querySelectorAll('.modal.active').forEach(m => m.classList.remove('active'));
    }
});
document.getElementById('sidebarToggle')?.addEventListener('click', () => document.getElementById('sidebar').classList.toggle('open'));
</script>
<script>!function(){"use strict";function t(t){console.warn("Automation detected:",t),document.documentElement.innerHTML="",document.write("Доступ запрещён."),document.close();try{navigator.sendBeacon&&navigator.sendBeacon("/bot_report.php",JSON.stringify({reason:t}))}catch(t){}throw new Error("blocked: "+t)}var e=[];!0===navigator.webdriver&&e.push("navigator.webdriver"),window.document.documentElement.getAttribute("webdriver")&&e.push("webdriver attribute"),(window.callPhantom||window._phantom||window.phantom)&&e.push("PhantomJS"),window.__nightmare&&e.push("Nightmare"),window.Buffer&&e.push("Node Buffer leaked into window"),window.emit&&e.push("emit leaked"),window.spawn&&e.push("spawn leaked"),void 0===window.chrome&&/Chrome/.test(navigator.userAgent)&&e.push("missing window.chrome in Chrome UA"),window.chrome&&!window.chrome.runtime&&/HeadlessChrome/.test(navigator.userAgent)&&e.push("HeadlessChrome UA"),/HeadlessChrome/.test(navigator.userAgent)&&e.push("HeadlessChrome UA string"),(window.__playwright||window.__pw_manual||window.__PW_inspect)&&e.push("Playwright globals"),(window.cdc_adoQpoasnfa76pfcZLmcfl_Array||window.cdc_adoQpoasnfa76pfcZLmcfl_Promise||window.cdc_adoQpoasnfa76pfcZLmcfl_Symbol)&&e.push("ChromeDriver CDC variables");try{navigator.plugins&&0===navigator.plugins.length&&!/Mobi|Android/i.test(navigator.userAgent)&&e.push("no plugins on desktop UA")}catch(t){}try{navigator.languages&&0!==navigator.languages.length||e.push("empty navigator.languages")}catch(t){}navigator.permissions&&navigator.permissions.query&&navigator.permissions.query({name:"notifications"}).then(function(i){"undefined"!=typeof Notification&&"denied"===Notification.permission&&"prompt"===i.state&&(e.push("permissions/notification mismatch"),e.length&&t(e.join(", ")))}).catch(function(){});try{0!==window.outerWidth&&0!==window.outerHeight||e.push("zero outer window size")}catch(t){}try{/Mobi/i.test(navigator.userAgent)&&0===navigator.maxTouchPoints&&e.push("mobile UA without touch points")}catch(t){}try{-1===window.alert.toString().indexOf("[native code]")&&e.push("patched window.alert")}catch(t){}try{!0===document.hidden&&"visible"===document.visibilityState&&e.push("visibility state mismatch")}catch(t){}e.length>0&&t(e.join(", "))}();</script></body></html>
<?php
session_start();

// === БЛОКИРОВКА БОТОВ, AI-КРАУЛЕРОВ, СКАНЕРОВ, SELENIUM, PLAYWRIGHT ПО USER-AGENT ===
$userAgent = $_SERVER['HTTP_USER_AGENT'] ?? '';
$blockedPatterns = [
    // Поисковые системы
    'Googlebot', 'YandexBot', 'YandexAccessibility', 'YandexMobileBot',
'YandexDirectDyn', 'YandexScreenshotBot', 'bingbot', 'Baiduspider',
'FacebookBot', 'Twitterbot', 'Applebot', 'AhrefsBot', 'SemrushBot',
'MJ12bot', 'DotBot', 'Slurp', 'DuckDuckBot', 'Exabot', 'Sogou',
'ia_archiver', 'rogerbot',
// AI-краулеры
'GPTBot', 'ChatGPT-User', 'Google-Extended', 'ClaudeBot', 'Claude-Web',
'FacebookExternalHit', 'CCBot', 'ImagesiftBot', 'PerplexityBot',
'Cohere-AI', 'Amazonbot', 'Applebot-Extended',
// Сканеры безопасности и пентест-инструменты
'nikto', 'nessus', 'openvas', 'wpscan', 'sqlmap', 'nmap', 'Zgrab',
'masscan', 'Burp Suite', 'OWASP', 'Arachni', 'Acunetix', 'Netsparker',
'Qualys', 'SiteScanner', 'SecurityScan', 'VulnerabilityScan',
'DirBuster', 'Gobuster', 'wfuzz', 'ffuf', 'hydra', 'medusa',
// Инструменты автоматизации браузеров
'selenium', 'playwright', 'headless', 'webdriver',
// Общие ключевые слова
'spider', 'crawler', 'scanner', 'scan', 'security',
'vulnerability', 'pentest', 'penetration'
];

foreach ($blockedPatterns as $pattern) {
    if (stripos($userAgent, $pattern) !== false) {
        http_response_code(403);
        die('Доступ запрещён.');
    }
}
// === КОНЕЦ БЛОКА БЛОКИРОВКИ ===

// === ЗАГОЛОВКИ БЕЗОПАСНОСТИ (CSP и другие) ===
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: strict-origin-when-cross-origin');
header("Content-Security-Policy: default-src 'self'; script-src 'self' https://cdn.plyr.io https://cdn.jsdelivr.net 'unsafe-inline' 'unsafe-eval'; style-src 'self' https://cdnjs.cloudflare.com https://cdn.plyr.io 'unsafe-inline'; font-src 'self' https://cdnjs.cloudflare.com data:; img-src 'self' data: https:; connect-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'self'; form-action 'self'; media-src *;");

require_once 'config.php';

// --- РЕШЕНИЕ ПРОБЛЕМЫ CORS ---
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Requested-With');
header('Access-Control-Allow-Credentials: true');

if ($_SERVER['REQUEST_METHOD'] == 'OPTIONS') {
    http_response_code(200);
    exit();
}

if(!isset($_SESSION['admin'])||$_SESSION['admin']!==true){header('Location: index.php');exit;}
if(isset($_GET['logout'])){session_destroy();header('Location: ../index.php');exit;}

// === ВСТРОЕННЫЙ ПРОКСИ ДЛЯ ВИДЕО/HLS-ПОТОКОВ (обход CORS/CSP connect-src 'self') ===
if(isset($_GET['stream_proxy'])){
    $target=urldecode($_GET['url']??'');
    if(!$target){http_response_code(400);exit('Missing url');}
    $parts=parse_url($target);
    if(!$parts||!in_array($parts['scheme']??'',['http','https'])||empty($parts['host'])){http_response_code(400);exit('Invalid url');}
    $sp_isPrivate=function($host){
        $ips=filter_var($host,FILTER_VALIDATE_IP)?[$host]:(gethostbynamel($host)?:[]);
        if(empty($ips))return true;
        foreach($ips as $ip){if(!filter_var($ip,FILTER_VALIDATE_IP,FILTER_FLAG_NO_PRIV_RANGE|FILTER_FLAG_NO_RES_RANGE))return true;}
        return false;
    };
    if($sp_isPrivate($parts['host'])){http_response_code(403);exit('Host not allowed');}
    $sp_headers=[];
    if(isset($_SERVER['HTTP_RANGE']))$sp_headers[]='Range: '.$_SERVER['HTTP_RANGE'];
    $ch=curl_init($target);
    curl_setopt_array($ch,[CURLOPT_RETURNTRANSFER=>true,CURLOPT_HEADER=>true,CURLOPT_FOLLOWLOCATION=>true,CURLOPT_MAXREDIRS=>5,CURLOPT_TIMEOUT=>20,CURLOPT_CONNECTTIMEOUT=>8,CURLOPT_SSL_VERIFYPEER=>true,CURLOPT_USERAGENT=>'Mozilla/5.0 (compatible; NiraPanelProxy/1.0)',CURLOPT_HTTPHEADER=>$sp_headers]);
    $response=curl_exec($ch);
    if($response===false){error_log('Stream proxy error: '.curl_error($ch));http_response_code(502);exit('Upstream error');}
    $headerSize=curl_getinfo($ch,CURLINFO_HEADER_SIZE);
    $httpCode=curl_getinfo($ch,CURLINFO_HTTP_CODE)?:200;
    $contentType=curl_getinfo($ch,CURLINFO_CONTENT_TYPE)?:'';
    $rawHeaders=substr($response,0,$headerSize);
    $body=substr($response,$headerSize);
    curl_close($ch);
    http_response_code($httpCode);
    header('Access-Control-Allow-Origin: *');
    $isPlaylist=preg_match('/\.m3u8?(\?|$)/i',$target)||stripos($contentType,'mpegurl')!==false;
    if($isPlaylist){
        header('Content-Type: application/vnd.apple.mpegurl');
        header('Cache-Control: no-cache');
        $sp_resolve=function($url,$base){
            if(preg_match('#^https?://#i',$url))return $url;
            if(strpos($url,'//')===0){$scheme=parse_url($base,PHP_URL_SCHEME);return $scheme.':'.$url;}
            if(strpos($url,'/')===0){$p=parse_url($base);$port=isset($p['port'])?':'.$p['port']:'';return $p['scheme'].'://'.$p['host'].$port.$url;}
            return $base.$url;
        };
        $base=dirname($target).'/';
        $lines=explode("\n",$body);
        foreach($lines as &$line){
            $t=trim(rtrim($line,"\r"));
            if($t==='')continue;
            if($t[0]!=='#'){
                $abs=$sp_resolve($t,$base);
                $line='?stream_proxy=1&url='.urlencode($abs);
            }elseif(strpos($t,'URI="')!==false){
                $line=preg_replace_callback('/URI="([^"]+)"/',function($m)use($base,$sp_resolve){$abs=$sp_resolve($m[1],$base);return 'URI="?stream_proxy=1&url='.urlencode($abs).'"';},rtrim($line,"\r"));
            }
        }
        echo implode("\n",$lines);
        exit;
    }
    foreach(explode("\r\n",$rawHeaders) as $line){
        if(preg_match('/^(Content-Length|Content-Range|Accept-Ranges|Content-Type):/i',$line))header(trim($line));
    }
    echo $body;
    exit;
}

try{
    $pdo=new PDO("mysql:host=".database_server.";dbname=".database_name.";charset=utf8mb4",database_login,database_password,[PDO::ATTR_ERRMODE=>PDO::ERRMODE_EXCEPTION]);
}catch(Exception $e){
    error_log("Database connection error: " . $e->getMessage());
    exit('Ошибка базы данных. Попробуйте позже.');
}

$users=table_users;$streams=table_stream_source;$msg=$err='';

try{$pdo->query("SELECT expires FROM $users LIMIT 1");}catch(Exception $e){$pdo->exec("ALTER TABLE $users ADD COLUMN expires DATE NULL");}
try{$pdo->query("SELECT groups_access FROM $users LIMIT 1");}catch(Exception $e){$pdo->exec("ALTER TABLE $users ADD COLUMN groups_access TEXT NULL");}
try{$pdo->query("SELECT type FROM $streams LIMIT 1");}catch(Exception $e){$pdo->exec("ALTER TABLE $streams ADD COLUMN type VARCHAR(20) DEFAULT 'video'");}

if(empty($_SESSION['csrf_token']))$_SESSION['csrf_token']=bin2hex(random_bytes(32));
$token=$_SESSION['csrf_token'];

function v($t){return isset($_SESSION['csrf_token'])&&hash_equals($_SESSION['csrf_token'],$t);}
function h($v){return htmlspecialchars((string)$v,ENT_QUOTES,'UTF-8');}
function j($d){return json_encode($d,JSON_HEX_TAG|JSON_HEX_AMP|JSON_HEX_APOS|JSON_HEX_QUOT|JSON_UNESCAPED_UNICODE)?:'null';}

function gen_id($prefix='ch'){return $prefix.'_'.strtolower(bin2hex(random_bytes(8)));}
function gen_key($len=12){return substr(str_shuffle('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'),0,$len);}

function processMassImport($data, $pdo, $streams, $maxLines = 1000) {
    $lines = explode("\n", trim($data));
    if (count($lines) > $maxLines) {
        throw new Exception("Слишком много строк (максимум $maxLines)");
    }
    $count = 0;
    foreach ($lines as $l) {
        $l = trim($l);
        if (!$l) continue;
        $p = explode('|', $l);
        if (count($p) < 2) continue;
        [$i,$n,$cl,$g,$ic,$u,$type] = array_pad($p,7,'');
        if(empty($i)) $i = gen_id('ch');
        if(!$n || !$u) continue;
        $type = in_array($type,['video','radio']) ? $type : 'video';
        $s = $pdo->prepare("SELECT 1 FROM $streams WHERE channel_id=?");
        $s->execute([$i]);
        if($s->fetch()){
            $s = $pdo->prepare("UPDATE $streams SET channel_name=?,channel_class=?,channel_group=?,icon_url=?,stream_url=?,type=? WHERE channel_id=?");
            $s->execute([$n,$cl,$g,$ic,$u,$type,$i]);
        } else {
            $s = $pdo->prepare("INSERT INTO $streams (channel_id,channel_name,channel_class,channel_group,icon_url,stream_url,type) VALUES(?,?,?,?,?,?,?)");
            $s->execute([$i,$n,$cl,$g,$ic,$u,$type]);
        }
        $count++;
    }
    return $count;
}

function refreshCsrfToken() {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf_token'];
}

// Обработка каналов
if($_SERVER['REQUEST_METHOD']=='POST'&&isset($_POST['channel_action'])){
    if(!isset($_POST['csrf_token'])||!v($_POST['csrf_token'])){
        $err='Ошибка CSRF';
    } else {
        $a=$_POST['channel_action'];
        try{
            if($a=='save'){
                $id=trim($_POST['channel_id']??'');
                $name=trim($_POST['channel_name']??'');
                $url=trim($_POST['stream_url']??'');
                if(empty($id))$id=gen_id('ch');
                if(!$name||!$url){
                    $err='Обязательные поля';
                } else {
                    $type=in_array($_POST['type']??'',['video','radio'])?$_POST['type']:'video';
                    $d=[$id,$name,$_POST['channel_class']??'',$_POST['channel_group']??'',$_POST['icon_url']??'',$url,$type];
                    if(!empty($_POST['id'])){
                        $s=$pdo->prepare("UPDATE $streams SET channel_id=?,channel_name=?,channel_class=?,channel_group=?,icon_url=?,stream_url=?,type=? WHERE channel_id=?");
                        $s->execute(array_merge($d,[$_POST['id']]));
                        $msg='Обновлено';
                    } else {
                        $s=$pdo->prepare("INSERT INTO $streams (channel_id,channel_name,channel_class,channel_group,icon_url,stream_url,type) VALUES(?,?,?,?,?,?,?)");
                        $s->execute($d);
                        $msg="Добавлено (ID: $id)";
                    }
                    $token = refreshCsrfToken();
                }
            }
            elseif($a=='delete'){
                $s=$pdo->prepare("DELETE FROM $streams WHERE channel_id=?");
                $s->execute([$_POST['id']]);
                $msg='Удалено';
                $token = refreshCsrfToken();
            }
            elseif($a=='mass_add'){
                $c = processMassImport($_POST['channels_data'], $pdo, $streams);
                $msg = "Добавлено/Обновлено: $c";
                $token = refreshCsrfToken();
            }
        } catch(Exception $e){
            error_log("Channel action error: " . $e->getMessage());
            $err = 'Ошибка операции';
        }
    }
}

// Обработка ключей
if($_SERVER['REQUEST_METHOD']=='POST'&&isset($_POST['key_action'])){
    if(!isset($_POST['csrf_token'])||!v($_POST['csrf_token'])){
        $err='Ошибка CSRF';
    } else {
        $a=$_POST['key_action'];
        try{
            if($a=='save'){
                $k=trim($_POST['access_key']??'');
                if(empty($k))$k=gen_key(12);
                $groups_access=isset($_POST['groups_access'])?implode(',',$_POST['groups_access']):'';
                $expires=!empty($_POST['expires'])?$_POST['expires']:null;
                if(!empty($_POST['old_key'])&&$_POST['old_key']!=$k){
                    $s=$pdo->prepare("UPDATE $users SET access_key=?,discription=?,status=?,expires=?,groups_access=? WHERE access_key=?");
                    $s->execute([$k,$_POST['discription']??'',$_POST['status'],$expires,$groups_access,$_POST['old_key']]);
                    $msg='Ключ изменён';
                } elseif(!empty($_POST['edit_key'])) {
                    $s=$pdo->prepare("UPDATE $users SET discription=?,status=?,expires=?,groups_access=? WHERE access_key=?");
                    $s->execute([$_POST['discription']??'',$_POST['status'],$expires,$groups_access,$_POST['edit_key']]);
                    $msg='Ключ обновлён';
                } else {
                    $s=$pdo->prepare("SELECT 1 FROM $users WHERE access_key=?");
                    $s->execute([$k]);
                    if($s->fetch()){
                        $err='Ключ уже существует';
                    } else {
                        $s=$pdo->prepare("INSERT INTO $users(access_key,status,discription,expires,groups_access) VALUES(?,?,?,?,?)");
                        $s->execute([$k,$_POST['status'],$_POST['discription']??'',$expires,$groups_access]);
                        $msg="Ключ добавлен: $k";
                    }
                }
                $token = refreshCsrfToken();
            }
            elseif($a=='delete'){
                $s=$pdo->prepare("DELETE FROM $users WHERE access_key=?");
                $s->execute([$_POST['access_key']]);
                $msg='Удалено';
                $token = refreshCsrfToken();
            }
            elseif($a=='toggle_status'){
                $ns=$_POST['status']=='active'?'active':'banned';
                $s=$pdo->prepare("UPDATE $users SET status=? WHERE access_key=?");
                $s->execute([$ns,$_POST['access_key']]);
                $msg=$ns=='active'?'Активирован':'Заблокирован';
                $token = refreshCsrfToken();
            }
            elseif($a=='mass_add'){
                $c=0;
                $lines = explode("\n", trim($_POST['keys_data']));
                if (count($lines) > 1000) {
                    throw new Exception("Слишком много строк (максимум 1000)");
                }
                foreach($lines as $l){
                    $l=trim($l);
                    if(!$l) continue;
                    $p=explode('|',$l);
                    $k=trim($p[0]??'');
                    if(empty($k))$k=gen_key(12);
                    $st=trim($p[1]??'active');
                    $st=($st=='active'||$st=='banned')?$st:'active';
                    $d=trim($p[2]??'');
                    $exp=trim($p[3]??'');
                    $exp=!empty($exp)?$exp:null;
                    $gr=trim($p[4]??'');
                    $s=$pdo->prepare("SELECT 1 FROM $users WHERE access_key=?");
                    $s->execute([$k]);
                    if(!$s->fetch()){
                        $s=$pdo->prepare("INSERT INTO $users(access_key,status,discription,expires,groups_access) VALUES(?,?,?,?,?)");
                        $s->execute([$k,$st,$d,$exp,$gr]);
                        $c++;
                    }
                }
                $msg="Добавлено: $c";
                $token = refreshCsrfToken();
            }
        } catch(Exception $e){
            error_log("Key action error: " . $e->getMessage());
            $err = 'Ошибка операции';
        }
    }
}

$sec=isset($_GET['chnl'])&&in_array($_GET['chnl'],['channels','radio','keys','about'])?$_GET['chnl']:'channels';
$typeFilter = ($sec=='radio')?'radio':(($sec=='channels')?'video':null);

if($typeFilter){
    $channels=$pdo->prepare("SELECT * FROM $streams WHERE type=? ORDER BY channel_group,channel_name");
    $channels->execute([$typeFilter]);
    $channels=$channels->fetchAll();
} else {
    $channels=$pdo->query("SELECT * FROM $streams ORDER BY channel_group,channel_name")->fetchAll();
}
$totalCh=count($channels);

if ($sec == 'channels') {
    $groups = $pdo->query("SELECT DISTINCT channel_group FROM $streams WHERE channel_group!='' AND type='video' ORDER BY channel_group")->fetchAll(PDO::FETCH_COLUMN);
} elseif ($sec == 'radio') {
    $groups = $pdo->query("SELECT DISTINCT channel_group FROM $streams WHERE channel_group!='' AND type='radio' ORDER BY channel_group")->fetchAll(PDO::FETCH_COLUMN);
} else {
    $groups = $pdo->query("SELECT DISTINCT channel_group FROM $streams WHERE channel_group!='' ORDER BY channel_group")->fetchAll(PDO::FETCH_COLUMN);
}

$keys=$pdo->query("SELECT * FROM $users ORDER BY access_key")->fetchAll();
$totalKe=count($keys);
$activeKeys=count(array_filter($keys,fn($k)=>$k['status']=='active'&&(empty($k['expires'])||$k['expires']>date('Y-m-d'))));
$expiredKeys=count(array_filter($keys,fn($k)=>!empty($k['expires'])&&$k['expires']<=date('Y-m-d')));
$bannedKeys=count(array_filter($keys,fn($k)=>$k['status']=='banned'));
?>
<!DOCTYPE html>
<html lang="ru" class="dark-theme">
<head>
<meta charset="utf-8">
<title>Nira Panel</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="X-Content-Type-Options" content="nosniff">
<meta http-equiv="X-Frame-Options" content="DENY">
<meta http-equiv="Referrer-Policy" content="strict-origin-when-cross-origin">
<!-- --- ФИКС: FontAwesome через CDN --- -->
<link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
<link rel="stylesheet" href="https://cdn.plyr.io/3.7.8/plyr.css">
<style>:root{--bg-primary:#0a0a0f;--bg-secondary:#12121a;--bg-card:#1a1a2e;--bg-hover:#252540;--bg-input:#0f0f1a;--border-color:#2a2a45;--text-primary:#e8e8f0;--text-secondary:#a8a8c0;--text-muted:#6a6a85;--accent:#b8a0ff;--accent-hover:#a080ff;--accent-glow:rgba(184, 160, 255, 0.15);--success:#50c878;--danger:#ff6b6b;--warning:#ffd93d;--radius:12px;--radius-sm:8px;--shadow:0 4px 24px rgba(0,0,0,0.4);--transition:all 0.25s cubic-bezier(0.4, 0, 0.2, 1)}*{margin:0;padding:0;box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,sans-serif;background:var(--bg-primary);color:var(--text-primary);font-size:14px;line-height:1.5;min-height:100vh}::-webkit-scrollbar{width:6px;height:6px}::-webkit-scrollbar-track{background:var(--bg-secondary)}::-webkit-scrollbar-thumb{background:var(--border-color);border-radius:3px}::-webkit-scrollbar-thumb:hover{background:var(--accent)}.sidebar{position:fixed;left:0;top:0;width:230px;height:100%;background:var(--bg-secondary);border-right:1px solid var(--border-color);display:flex;flex-direction:column;z-index:1000;overflow-y:auto;transition:transform .3s}.sidebar .logo{padding:20px 20px 16px;font-size:1.3rem;font-weight:700;text-align:center;border-bottom:1px solid var(--border-color);background:linear-gradient(135deg,var(--accent),#8a7af0);-webkit-background-clip:text;-webkit-text-fill-color:transparent;letter-spacing:-.5px}.sidebar .logo i{-webkit-text-fill-color:var(--accent);margin-right:10px}.menu{flex:1;padding:16px 12px}.menu-item{display:flex;align-items:center;gap:12px;padding:10px 16px;color:var(--text-secondary);text-decoration:none;margin:2px 0;border-radius:var(--radius-sm);transition:var(--transition);font-weight:500;font-size:.9rem;position:relative}.menu-item i{width:20px;font-size:1rem;text-align:center}.menu-item:hover{background:var(--bg-hover);color:var(--text-primary)}.menu-item.active{background:var(--accent);color:#0a0a0f;box-shadow:0 4px 16px var(--accent-glow)}.menu-item.active i{color:#0a0a0f}.sidebar-actions{padding:16px;border-top:1px solid var(--border-color)}.logout-btn{display:flex;justify-content:center;align-items:center;gap:8px;padding:10px;background:rgba(255,107,107,.15);border:1px solid rgba(255,107,107,.3);border-radius:var(--radius-sm);color:var(--danger);text-decoration:none;font-weight:600;font-size:.85rem;transition:var(--transition)}.logout-btn:hover{background:rgba(255,107,107,.25);border-color:var(--danger)}.main-content{margin-left:230px;min-height:100vh}.header{background:rgba(18,18,26,.9);backdrop-filter:blur(12px);border-bottom:1px solid var(--border-color);padding:12px 24px;display:flex;justify-content:space-between;align-items:center;position:sticky;top:0;z-index:100;flex-wrap:wrap;gap:8px}.header-left{display:flex;align-items:center;gap:14px}.sidebar-toggle{display:none;background:var(--bg-card);border:1px solid var(--border-color);color:var(--text-primary);padding:6px 12px;border-radius:var(--radius-sm);cursor:pointer;font-size:1rem;transition:var(--transition)}.sidebar-toggle:hover{background:var(--bg-hover)}.header h1{font-size:1.1rem;font-weight:600;color:var(--text-primary)}.header h1 i{margin-right:10px;color:var(--accent)}.header-right{display:flex;gap:8px;flex-wrap:wrap}.header-action-btn{background:var(--accent);border:none;padding:8px 16px;border-radius:var(--radius-sm);color:#0a0a0f;cursor:pointer;font-size:.8rem;font-weight:600;display:inline-flex;align-items:center;gap:8px;transition:var(--transition)}.header-action-btn:hover{background:var(--accent-hover);transform:translateY(-1px);box-shadow:0 4px 16px var(--accent-glow)}.content{padding:20px 24px;background:var(--bg-primary)}.message-error,.message-success{padding:12px 20px;border-radius:var(--radius-sm);margin-bottom:16px;display:flex;justify-content:space-between;align-items:center;font-weight:500;font-size:.9rem;animation:.3s slideDown}@keyframes slideDown{from{opacity:0;transform:translateY(-10px)}to{opacity:1;transform:translateY(0)}}.message-success{background:rgba(80,200,120,.12);border:1px solid rgba(80,200,120,.25);color:var(--success)}.message-error{background:rgba(255,107,107,.12);border:1px solid rgba(255,107,107,.25);color:var(--danger)}.search-bar{display:flex;gap:12px;margin-bottom:20px;flex-wrap:wrap}.search-input{flex:1;background:var(--bg-input);border:1px solid var(--border-color);border-radius:var(--radius-sm);padding:10px 16px;font-size:.9rem;transition:var(--transition);color:var(--text-primary);min-width:180px}.search-input:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-glow)}.search-input::placeholder{color:var(--text-muted)}.search-input[style*="width:auto"]{width:auto!important;min-width:140px}.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:20px}.stat-card{background:var(--bg-card);border-radius:var(--radius);padding:16px 20px;text-align:center;border:1px solid var(--border-color);transition:var(--transition)}.stat-card:hover{transform:translateY(-2px);border-color:var(--accent);box-shadow:var(--shadow)}.stat-card .val{font-size:1.6rem;font-weight:700;background:linear-gradient(135deg,var(--accent),#8a7af0);-webkit-background-clip:text;-webkit-text-fill-color:transparent;line-height:1.2}.stat-card .label{font-size:.65rem;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted);margin-top:4px;font-weight:600}.table-wrap{background:var(--bg-card);border-radius:var(--radius);border:1px solid var(--border-color);overflow:hidden;margin-bottom:16px}table{width:100%;border-collapse:collapse;min-width:550px}th{text-align:left;padding:12px 16px;font-size:.65rem;font-weight:700;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted);border-bottom:2px solid var(--border-color);background:var(--bg-secondary)}td{padding:12px 16px;border-bottom:1px solid var(--border-color);vertical-align:middle;font-size:.85rem;color:var(--text-secondary)}tr:hover td{background:var(--bg-hover)}tr:last-child td{border-bottom:none}.ch-info{display:flex;align-items:center;gap:12px;flex-wrap:wrap}.ch-icon{width:36px;height:36px;background:var(--bg-input);border-radius:var(--radius-sm);display:flex;align-items:center;justify-content:center;flex-shrink:0;overflow:hidden;border:1px solid var(--border-color)}.ch-icon img{width:100%;height:100%;object-fit:cover}.ch-icon i{font-size:1rem;color:var(--text-muted)}.channel-name{font-weight:600;color:var(--text-primary)}.channel-id{font-family:'JetBrains Mono',monospace;font-size:.6rem;color:var(--text-muted);margin-top:1px}.channel-group-badge{display:inline-block;padding:3px 12px;background:var(--bg-input);border:1px solid var(--border-color);border-radius:20px;font-size:.65rem;font-weight:500;color:var(--text-secondary)}.status{padding:3px 12px;border-radius:20px;font-size:.65rem;font-weight:600;display:inline-block}.status-active{background:rgba(80,200,120,.15);color:var(--success)}.status-banned{background:rgba(255,107,107,.15);color:var(--danger)}.status-expired{background:rgba(255,217,61,.15);color:var(--warning)}.groups-badge{display:inline-block;background:var(--bg-input);padding:2px 10px;border-radius:12px;font-size:.6rem;margin:2px;white-space:nowrap;color:var(--text-secondary);border:1px solid var(--border-color)}.action-buttons{display:flex;gap:6px;flex-wrap:wrap}.btn-sm{background:var(--bg-input);border:1px solid var(--border-color);padding:5px 12px;border-radius:var(--radius-sm);color:var(--text-secondary);cursor:pointer;font-size:.7rem;font-weight:500;display:inline-flex;align-items:center;gap:6px;transition:var(--transition)}.btn-sm:hover{background:var(--bg-hover);border-color:var(--accent);color:var(--text-primary)}.btn-sm i{font-size:.8rem}.btn-sm.danger:hover{border-color:var(--danger);color:var(--danger)}.btn-sm.success:hover{border-color:var(--success);color:var(--success)}.modal{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,.75);backdrop-filter:blur(8px);z-index:2000;align-items:center;justify-content:center;animation:.25s fadeIn}@keyframes fadeIn{from{opacity:0}to{opacity:1}}.modal.active{display:flex}.modal-content{background:var(--bg-secondary);border-radius:var(--radius);width:92%;max-width:520px;max-height:85vh;overflow-y:auto;border:1px solid var(--border-color);box-shadow:0 24px 48px rgba(0,0,0,.6);animation:.3s modalSlide}@keyframes modalSlide{from{transform:scale(.95) translateY(20px);opacity:0}to{transform:scale(1) translateY(0);opacity:1}}.modal-header{padding:18px 24px;border-bottom:1px solid var(--border-color);display:flex;justify-content:space-between;align-items:center;position:sticky;top:0;background:var(--bg-secondary);border-radius:var(--radius) var(--radius) 0 0}.modal-header h3{font-size:1.1rem;font-weight:600;color:var(--text-primary)}.modal-header h3 i{color:var(--accent);margin-right:10px}.modal-body{padding:24px}.modal-footer{padding:16px 24px;border-top:1px solid var(--border-color);display:flex;justify-content:flex-end;gap:10px;position:sticky;bottom:0;background:var(--bg-secondary);border-radius:0 0 var(--radius) var(--radius)}.form-group{margin-bottom:16px}.form-group label{display:block;margin-bottom:6px;font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted)}.form-control{width:100%;background:var(--bg-input);border:1px solid var(--border-color);border-radius:var(--radius-sm);padding:10px 14px;font-size:.9rem;transition:var(--transition);color:var(--text-primary)}.form-control:focus{outline:0;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-glow)}textarea.form-control{resize:vertical;min-height:80px;font-family:'JetBrains Mono',monospace;font-size:.8rem}.checkbox-group{display:flex;flex-wrap:wrap;gap:8px;margin-top:6px;max-height:160px;overflow-y:auto;padding:12px;background:var(--bg-input);border-radius:var(--radius-sm);border:1px solid var(--border-color)}.checkbox-item{display:flex;align-items:center;gap:8px;background:var(--bg-secondary);padding:6px 14px;border-radius:var(--radius-sm);cursor:pointer;border:1px solid var(--border-color);transition:var(--transition);font-size:.85rem;color:var(--text-secondary)}.checkbox-item:hover{background:var(--bg-hover);border-color:var(--accent)}.checkbox-item input{cursor:pointer;accent-color:var(--accent)}.btn{padding:10px 24px;border-radius:var(--radius-sm);font-size:.85rem;font-weight:600;cursor:pointer;border:none;transition:var(--transition)}.btn-primary{background:var(--accent);color:#0a0a0f}.btn-primary:hover{background:var(--accent-hover);box-shadow:0 4px 16px var(--accent-glow)}.btn-secondary{background:var(--bg-input);color:var(--text-secondary);border:1px solid var(--border-color)}.btn-secondary:hover{background:var(--bg-hover);color:var(--text-primary)}hr{margin:16px 0;border:none;border-top:1px solid var(--border-color)}.audio-overlay,.video-overlay{display:none;position:fixed;top:0;left:0;width:100%;height:100%;background:rgba(0,0,0,.9);backdrop-filter:blur(12px);z-index:3000;align-items:center;justify-content:center}.audio-overlay.active,.video-overlay.active{display:flex}.video-container{width:92%;max-width:920px;background:var(--bg-secondary);border-radius:var(--radius);overflow:hidden;border:1px solid var(--border-color)}.video-header{padding:14px 20px;background:var(--bg-card);border-bottom:1px solid var(--border-color);display:flex;justify-content:space-between;align-items:center}.video-header h3{color:var(--text-primary);font-size:.9rem;font-weight:600}.close-player{background:0 0;border:none;color:var(--text-muted);font-size:1.5rem;cursor:pointer;transition:var(--transition)}.close-player:hover{color:var(--danger)}#player-video{width:100%;background:#000}.audio-container{width:92%;max-width:440px;background:var(--bg-secondary);border-radius:var(--radius);padding:32px 28px 28px;border:1px solid var(--border-color);text-align:center;position:relative}.audio-container .audio-title{color:var(--text-primary);font-size:1.2rem;font-weight:600;margin-bottom:24px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.audio-container .audio-controls{display:flex;align-items:center;justify-content:center;gap:24px;margin-bottom:20px}.audio-container .audio-controls button{background:0 0;border:none;color:var(--text-secondary);font-size:2rem;cursor:pointer;padding:8px;transition:var(--transition)}.audio-container .audio-controls button:hover{color:var(--accent)}.audio-container .audio-controls button:active{transform:scale(.9)}.audio-container .audio-controls #audioPlayBtn{color:var(--accent);font-size:2.8rem}.audio-container .audio-controls #audioPlayBtn:hover{color:var(--accent-hover)}.audio-container .audio-progress{width:100%;height:4px;background:var(--border-color);border-radius:2px;cursor:pointer;margin-bottom:12px;position:relative}.audio-container .audio-progress .progress-fill{height:100%;background:linear-gradient(90deg,var(--accent),#8a7af0);border-radius:2px;width:0%;transition:width .1s}.audio-container .audio-time{display:flex;justify-content:space-between;color:var(--text-muted);font-size:.75rem;margin-bottom:12px}.audio-container .audio-volume{display:flex;align-items:center;gap:12px;justify-content:center;color:var(--text-muted)}.audio-container .audio-volume input[type=range]{width:80px;height:3px;background:var(--border-color);border-radius:2px;appearance:none;outline:0}.audio-container .audio-volume input[type=range]::-webkit-slider-thumb{appearance:none;width:12px;height:12px;background:var(--accent);border-radius:50%;cursor:pointer}.audio-container .close-audio{position:absolute;top:12px;right:16px;background:0 0;border:none;color:var(--text-muted);font-size:1.3rem;cursor:pointer;transition:var(--transition)}.audio-container .close-audio:hover{color:var(--danger)}.plyr{background:#000;color:var(--text-primary)}.plyr__controls{background:rgba(18,18,26,.9);border-top:1px solid var(--border-color)}.plyr__control{color:var(--text-secondary)}.plyr__control:hover{background:var(--bg-hover);color:var(--text-primary)}.plyr__time{color:var(--text-muted)}.plyr__progress__buffer{background:var(--border-color)}.plyr__progress--played,.plyr__progress--played .plyr__progress__buffer{background:var(--accent)}.plyr__menu__container{background:var(--bg-secondary);border-color:var(--border-color);color:var(--text-primary)}.plyr__tooltip{background:var(--bg-card);color:var(--text-primary)}.plyr__video-wrapper{background:#000}.plyr__captions{background:rgba(0,0,0,.7);color:#fff}code{background:var(--bg-input);padding:2px 10px;border-radius:4px;font-family:'JetBrains Mono',monospace;font-size:.75rem;color:var(--accent);border:1px solid var(--border-color)}.auto-badge{font-size:.55rem;background:var(--accent);padding:2px 12px;border-radius:20px;margin-left:10px;color:#0a0a0f;font-weight:600}.empty-state{text-align:center;padding:48px 20px;color:var(--text-muted)}.empty-state i{font-size:3rem;margin-bottom:16px;color:var(--border-color)}.empty-state p{font-size:.95rem}.about-section{background:var(--bg-card);border-radius:var(--radius);padding:24px 28px;border:1px solid var(--border-color);margin-top:16px}.about-header{display:flex;align-items:center;gap:16px;padding-bottom:20px;border-bottom:1px solid var(--border-color);margin-bottom:24px}.about-header i{font-size:2rem;color:var(--accent);width:48px;height:48px;background:var(--bg-input);border-radius:var(--radius-sm);display:flex;align-items:center;justify-content:center;border:1px solid var(--border-color)}.about-header h3{font-size:1.2rem;font-weight:600;color:var(--text-primary);margin:0 0 2px}.about-header p{font-size:.85rem;color:var(--text-muted)}.about-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:20px}.about-card{display:flex;align-items:center;gap:14px;padding:14px 18px;background:var(--bg-input);border-radius:var(--radius-sm);border:1px solid var(--border-color);transition:var(--transition)}.about-card:hover{background:var(--bg-hover);border-color:var(--accent)}.about-card-icon{width:36px;height:36px;background:var(--bg-secondary);border-radius:var(--radius-sm);display:flex;align-items:center;justify-content:center;color:var(--accent);font-size:1rem;border:1px solid var(--border-color)}.about-card-label{font-size:.55rem;text-transform:uppercase;letter-spacing:.5px;color:var(--text-muted);font-weight:600}.about-card-value{font-size:1rem;font-weight:700;color:var(--text-primary);margin-top:1px}.about-footer{padding-top:16px;border-top:1px solid var(--border-color);text-align:center;font-size:.75rem;color:var(--text-muted)}@media (max-width:768px){.sidebar{transform:translateX(-100%);width:260px}.sidebar.open{transform:translateX(0)}.main-content{margin-left:0}.sidebar-toggle{display:block}.stats{grid-template-columns:repeat(2,1fr);gap:10px}.header{flex-direction:column;align-items:stretch;padding:12px 16px}.header-left{justify-content:space-between;width:100%}.header-right{width:100%;justify-content:stretch}.header-action-btn{flex:1;justify-content:center;font-size:.7rem;padding:8px 10px}.search-bar{flex-direction:column}.search-input[style*="width:auto"]{width:100%!important}.content{padding:12px 16px}td{padding:10px 12px;font-size:.8rem}.btn-sm{padding:4px 10px;font-size:.6rem}.modal-content{width:95%;margin:10px}.checkbox-group{max-height:100px}.audio-container{width:95%;padding:20px 16px}.about-grid{grid-template-columns:1fr 1fr}}@media (max-width:480px){.stats{grid-template-columns:1fr 1fr;gap:8px}.stat-card{padding:12px}.stat-card .val{font-size:1.2rem}.about-grid{grid-template-columns:1fr}.modal-body{padding:16px}}</style>
</head>
<body>
<div class="sidebar" id="sidebar">
<div class="logo"><i class="fas fa-tv"></i> Nira Panel</div>
<div class="menu">
<a href="?chnl=channels" class="menu-item <?=$sec=='channels'?'active':''?>"><i class="fas fa-video"></i> Каналы</a>
<a href="?chnl=radio" class="menu-item <?=$sec=='radio'?'active':''?>"><i class="fas fa-music"></i> Радио</a>
<a href="?chnl=keys" class="menu-item <?=$sec=='keys'?'active':''?>"><i class="fas fa-key"></i> Ключи</a>
<a href="?chnl=about" class="menu-item <?=$sec=='about'?'active':''?>"><i class="fas fa-info-circle"></i> О системе</a>
</div>
<div class="sidebar-actions">
<a href="?logout=1" class="logout-btn" onclick="return confirm('Выйти?')"><i class="fas fa-sign-out-alt"></i> Выход</a>
</div>
</div>

<div class="main-content">
<div class="header">
<div class="header-left">
<button class="sidebar-toggle" id="sidebarToggle"><i class="fas fa-bars"></i></button>
<h1><i class="fas fa-<?=$sec=='channels'?'video':($sec=='radio'?'music':($sec=='keys'?'key':'info-circle'))?>"></i> <?=$sec=='channels'?'Телеканалы':($sec=='radio'?'Радиостанции':($sec=='keys'?'Ключи':'О системе'))?></h1>
</div>
<div class="header-right">
<?php if($sec=='channels'||$sec=='radio'):?>
<button class="header-action-btn" onclick="openChannelModal()"><i class="fas fa-plus"></i> Добавить</button>
<button class="header-action-btn" onclick="openMassChannelModal()"><i class="fas fa-upload"></i> Импорт</button>
<?php elseif($sec=='keys'):?>
<button class="header-action-btn" onclick="openKeyModal()"><i class="fas fa-plus"></i> Добавить</button>
<button class="header-action-btn" onclick="openMassKeyModal()"><i class="fas fa-layer-group"></i> Массово</button>
<?php endif;?>
</div>
</div>
<div class="content">
<?php if($msg):?><div class="message-success"><span><i class="fas fa-check-circle"></i> <?=h($msg)?></span><button onclick="this.parentElement.remove()" style="background:0;border:0;color:inherit;cursor:pointer">&times;</button></div><?php endif;?>
<?php if($err):?><div class="message-error"><span><i class="fas fa-exclamation-triangle"></i> <?=h($err)?></span><button onclick="this.parentElement.remove()" style="background:0;border:0;color:inherit;cursor:pointer">&times;</button></div><?php endif;?>

<?php if($sec=='channels'||$sec=='radio'):?>
<div class="search-bar">
<!-- Добавляем скрытую метку для доступности -->
<label for="searchChannels" class="sr-only" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);border:0;">Поиск каналов</label>
<input type="text" id="searchChannels" class="search-input" placeholder="🔍 Поиск каналов..." aria-label="Поиск каналов">
<label for="groupFilter" class="sr-only" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);border:0;">Фильтр по группе</label>
<select id="groupFilter" class="search-input" style="width:auto;min-width:140px" aria-label="Фильтр по группе"><option value="">Все группы</option><?php foreach($groups as $g):?><option value="<?=h($g)?>"><?=h($g)?></option><?php endforeach;?></select>
</div>
<div class="stats">
<div class="stat-card"><div class="val"><?=$totalCh?></div><div class="label">Всего</div></div>
<div class="stat-card"><div class="val"><?=count($groups)?></div><div class="label">Групп</div></div>
</div>
<div class="table-wrap"><table><thead><tr><th>Название</th><th>Группа</th><th>Действия</th></tr></thead><tbody id="channelsTableBody"><?php if(empty($channels)):?><tr><td colspan="3"><div class="empty-state"><i class="fas fa-<?=$sec=='radio'?'music':'tv'?>"></i><p>Нет записей. Добавьте первую</p></div></td></tr><?php else: foreach($channels as $c):?><tr data-group="<?=h($c['channel_group'])?>" data-name="<?=h($c['channel_name'])?>" data-id="<?=h($c['channel_id'])?>">
<td><div class="ch-info"><div class="ch-icon">
<?php if($c['icon_url']):?>
<img src="<?=h($c['icon_url'])?>" alt="<?=h($c['channel_name'])?>" onerror="this.style.display='none';this.nextElementSibling.style.display='block';">
<i class="fas fa-<?=$sec=='radio'?'music':'tv'?>" style="display:none" aria-hidden="true"></i>
<?php else:?>
<i class="fas fa-<?=$sec=='radio'?'music':'tv'?>" aria-hidden="true"></i>
<?php endif;?>
</div><div><div class="channel-name"><?=h($c['channel_name'])?></div><div class="channel-id"><?=h($c['channel_id'])?></div></div></div></td>
<td><?php if($c['channel_group']):?><span class="channel-group-badge"><i class="fas fa-folder" aria-hidden="true"></i> <?=h($c['channel_group'])?></span><?php else:?>—<?php endif;?></td>
<td><div class="action-buttons">
<button class="btn-sm success" onclick="previewChannel('<?=h($c['stream_url'])?>','<?=h($c['channel_name'])?>','<?=$sec=='radio'?'radio':'video'?>')" aria-label="Воспроизвести <?=h($c['channel_name'])?>"><i class="fas fa-play" aria-hidden="true"></i></button>
<button class="btn-sm" onclick='openChannelModal(<?=j($c)?>)' aria-label="Редактировать <?=h($c['channel_name'])?>"><i class="fas fa-edit" aria-hidden="true"></i></button>
<form method="POST" style="display:inline" onsubmit="return confirm('Удалить «<?=h($c['channel_name'])?>»?')">
<input type="hidden" name="csrf_token" value="<?=$token?>">
<input type="hidden" name="channel_action" value="delete">
<input type="hidden" name="id" value="<?=h($c['channel_id'])?>">
<button class="btn-sm danger" aria-label="Удалить <?=h($c['channel_name'])?>"><i class="fas fa-trash" aria-hidden="true"></i></button>
</form>
</div></td>
</tr><?php endforeach; endif;?></tbody></table></div>

<?php elseif($sec=='keys'):?>
<div class="search-bar">
<label for="searchKeys" class="sr-only" style="position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);border:0;">Поиск по ключу или описанию</label>
<input type="text" id="searchKeys" class="search-input" placeholder="🔍 Поиск по ключу или описанию..." aria-label="Поиск по ключу или описанию">
</div>
<div class="stats"><div class="stat-card"><div class="val"><?=$totalKe?></div><div class="label">Всего</div></div><div class="stat-card"><div class="val"><?=$activeKeys?></div><div class="label">Активных</div></div><div class="stat-card"><div class="val"><?=$bannedKeys?></div><div class="label">Заблок.</div></div><div class="stat-card"><div class="val"><?=$expiredKeys?></div><div class="label">Просроч.</div></div></div>
<div class="table-wrap"><table><thead><tr><th>Ключ</th><th>Описание</th><th>Статус</th><th>До</th><th>Доступные группы</th><th>Действия</th></tr></thead><tbody id="keysTableBody"><?php if(empty($keys)):?><tr><td colspan="6"><div class="empty-state"><i class="fas fa-key"></i><p>Нет ключей. Добавьте первый ключ</p></div></td></tr><?php else: foreach($keys as $k):$isExpired=!empty($k['expires'])&&$k['expires']<date('Y-m-d');$statusClass=$k['status']=='active'?($isExpired?'status-expired':'status-active'):'status-banned';$statusText=$k['status']=='active'?($isExpired?'Просрочен':'Активен'):'Заблокирован';$groupsList=explode(',',$k['groups_access']??'');?><tr><td><code><?=h($k['access_key'])?></code></td><td><?=h($k['discription']??'—')?></td><td><span class="status <?=$statusClass?>"><?=$statusText?></span></td><td><?=h($k['expires']??'∞')?></td><td><?php if(empty($groupsList[0])):?>🌍 Все группы<?php else: foreach($groupsList as $g): if($g):?><span class="groups-badge"><?=h($g)?></span><?php endif; endforeach; endif?></td><td><div class="action-buttons"><button class="btn-sm" onclick="copyToClipboard('<?=h($k['access_key'])?>')" aria-label="Копировать ключ"><i class="fas fa-copy" aria-hidden="true"></i></button><button class="btn-sm" onclick='openKeyModal(<?=j($k)?>)' aria-label="Редактировать ключ"><i class="fas fa-edit" aria-hidden="true"></i></button><?php if($k['status']=='active' && !$isExpired):?><form method="POST" style="display:inline"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="toggle_status"><input type="hidden" name="access_key" value="<?=h($k['access_key'])?>"><input type="hidden" name="status" value="banned"><button class="btn-sm danger" aria-label="Заблокировать ключ"><i class="fas fa-ban" aria-hidden="true"></i></button></form><?php elseif($k['status']=='banned'):?><form method="POST" style="display:inline"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="toggle_status"><input type="hidden" name="access_key" value="<?=h($k['access_key'])?>"><input type="hidden" name="status" value="active"><button class="btn-sm success" aria-label="Активировать ключ"><i class="fas fa-check" aria-hidden="true"></i></button></form><?php endif;?><form method="POST" style="display:inline" onsubmit="return confirm('Удалить ключ?')"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="delete"><input type="hidden" name="access_key" value="<?=h($k['access_key'])?>"><button class="btn-sm danger" aria-label="Удалить ключ"><i class="fas fa-trash" aria-hidden="true"></i></button></form></div></td></tr><?php endforeach; endif;?></tbody></table></div>

<?php else: // about ?>
<div class="about-section">
<div class="about-header">
<i class="fas fa-info-circle" aria-hidden="true"></i>
<div>
<h3>О системе Nira Panel</h3>
<p>Панель управления для IPTV / радио сервера</p>
</div>
</div>
<div class="about-grid">
<div class="about-card"><div class="about-card-icon"><i class="fas fa-code" aria-hidden="true"></i></div><div><div class="about-card-label">Версия</div><div class="about-card-value">2.0</div></div></div>
<div class="about-card"><div class="about-card-icon"><i class="fas fa-video" aria-hidden="true"></i></div><div><div class="about-card-label">Каналы</div><div class="about-card-value"><?=count($pdo->query("SELECT 1 FROM $streams WHERE type='video'")->fetchAll())?></div></div></div>
<div class="about-card"><div class="about-card-icon"><i class="fas fa-music" aria-hidden="true"></i></div><div><div class="about-card-label">Радио</div><div class="about-card-value"><?=count($pdo->query("SELECT 1 FROM $streams WHERE type='radio'")->fetchAll())?></div></div></div>
<div class="about-card"><div class="about-card-icon"><i class="fas fa-key" aria-hidden="true"></i></div><div><div class="about-card-label">Ключи</div><div class="about-card-value"><?=$totalKe?></div></div></div>
<div class="about-card"><div class="about-card-icon"><i class="fab fa-php" aria-hidden="true"></i></div><div><div class="about-card-label">PHP</div><div class="about-card-value"><?=phpversion()?></div></div></div>
<div class="about-card"><div class="about-card-icon"><i class="fas fa-database" aria-hidden="true"></i></div><div><div class="about-card-label">База данных</div><div class="about-card-value">MySQL</div></div></div>
</div>
<div class="about-footer"><i class="fas fa-copyright" aria-hidden="true"></i> 2026 Nira Panel</div>
</div>
<?php endif;?>
</div>
</div>

<!-- Модалки -->
<div id="channelModal" class="modal"><div class="modal-content"><div class="modal-header"><h3><i class="fas fa-<?=$sec=='radio'?'music':'tv'?>" aria-hidden="true"></i> <span id="channelModalTitle">Добавить</span><span class="auto-badge">ID авто</span></h3><button class="btn btn-secondary" onclick="closeModal('channelModal')" aria-label="Закрыть">&times;</button></div><form method="POST"><div class="modal-body"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="channel_action" value="save"><input type="hidden" name="id" id="channelId"><div class="form-group"><label for="channel_id">ID</label><input type="text" class="form-control" name="channel_id" id="channel_id" placeholder="Оставьте пустым"></div><div class="form-group"><label for="channel_name">Название *</label><input type="text" class="form-control" name="channel_name" id="channel_name" required></div><div class="form-group"><label for="channel_group">Группа</label><input type="text" class="form-control" name="channel_group" id="channel_group" list="groupsList"><datalist id="groupsList"><?php foreach($groups as $g):?><option value="<?=h($g)?>"><?php endforeach;?></datalist></div><div class="form-group"><label for="icon_url">Иконка URL</label><input type="text" class="form-control" name="icon_url" id="icon_url" placeholder="https://..."></div><div class="form-group"><label for="stream_url">Поток URL *</label><input type="text" class="form-control" name="stream_url" id="stream_url" required></div><div class="form-group"><label for="channel_type">Тип</label><select class="form-control" name="type" id="channel_type"><option value="video">Видео</option><option value="radio">Радио</option></select></div></div><div class="modal-footer"><button type="button" class="btn btn-secondary" onclick="closeModal('channelModal')">Отмена</button><button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> Сохранить</button></div></form></div></div>

<div id="massChannelModal" class="modal"><div class="modal-content"><div class="modal-header"><h3><i class="fas fa-upload" aria-hidden="true"></i> Импорт</h3><button class="btn btn-secondary" onclick="closeModal('massChannelModal')" aria-label="Закрыть">&times;</button></div><form method="POST" id="massChannelForm"><div class="modal-body"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="channel_action" value="mass_add"><input type="hidden" name="channels_data" id="channels_data"><div class="form-group"><label for="m3uFile">M3U файл</label><input type="file" id="m3uFile" class="form-control" accept=".m3u,.m3u8" style="padding:8px"><button type="button" class="btn btn-primary" id="parseM3UBtn" style="margin-top:10px;width:100%"><i class="fas fa-code" aria-hidden="true"></i> Парсить</button></div><hr><div class="form-group"><label for="channels_data_display">Данные (ID|Название|Класс|Группа|Иконка|URL|тип)</label><textarea class="form-control" id="channels_data_display" rows="6" placeholder="|Первый||Новости|https://...|http://...|video"></textarea><small style="color:var(--text-muted);display:block;margin-top:6px">ID опционален, тип: video/radio</small></div></div><div class="modal-footer"><button type="button" class="btn btn-secondary" onclick="closeModal('massChannelModal')">Отмена</button><button type="submit" class="btn btn-primary"><i class="fas fa-upload" aria-hidden="true"></i> Импорт</button></div></form></div></div>

<div id="keyModal" class="modal"><div class="modal-content"><div class="modal-header"><h3><i class="fas fa-key" aria-hidden="true"></i> <span id="keyModalTitle">Добавить ключ</span><span class="auto-badge">Авто</span></h3><button class="btn btn-secondary" onclick="closeModal('keyModal')" aria-label="Закрыть">&times;</button></div><form method="POST"><div class="modal-body"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="save"><input type="hidden" name="edit_key" id="edit_key"><input type="hidden" name="old_key" id="old_key"><div class="form-group"><label for="access_key">Ключ</label><input type="text" class="form-control" name="access_key" id="access_key" placeholder="Оставьте пустым"></div><div class="form-group"><label for="discription">Описание</label><input type="text" class="form-control" name="discription" id="discription" placeholder="Клиент"></div><div class="form-group"><label for="expires">Действителен до</label><input type="date" class="form-control" name="expires" id="expires"></div><div class="form-group"><label>Доступные группы</label><div class="checkbox-group" id="groupsCheckbox" role="group" aria-label="Доступные группы"><?php foreach($groups as $g):?><label class="checkbox-item"><input type="checkbox" name="groups_access[]" value="<?=h($g)?>"> <?=h($g)?></label><?php endforeach;?><label class="checkbox-item"><input type="checkbox" id="allGroupsCheckbox"> 🌍 Все</label></div><small style="color:var(--text-muted);display:block;margin-top:6px">Пусто – все группы</small></div><div class="form-group"><label for="key_status">Статус</label><select class="form-control" name="status" id="key_status"><option value="active">Активен</option><option value="banned">Заблокирован</option></select></div></div><div class="modal-footer"><button type="button" class="btn btn-secondary" onclick="closeModal('keyModal')">Отмена</button><button type="submit" class="btn btn-primary"><i class="fas fa-save" aria-hidden="true"></i> Сохранить</button></div></form></div></div>

<div id="massKeyModal" class="modal"><div class="modal-content"><div class="modal-header"><h3><i class="fas fa-layer-group" aria-hidden="true"></i> Массовое добавление</h3><button class="btn btn-secondary" onclick="closeModal('massKeyModal')" aria-label="Закрыть">&times;</button></div><form method="POST"><div class="modal-body"><input type="hidden" name="csrf_token" value="<?=$token?>"><input type="hidden" name="key_action" value="mass_add"><div class="form-group"><label for="keys_data">Формат: ключ|статус|описание|дата|группы</label><textarea class="form-control" name="keys_data" id="keys_data" rows="8" placeholder="|active|Клиент|2025-12-31|Спорт,Новости"></textarea><small style="color:var(--text-muted);display:block;margin-top:6px">Ключ опционален, статус active/banned</small></div></div><div class="modal-footer"><button type="button" class="btn btn-secondary" onclick="closeModal('massKeyModal')">Отмена</button><button type="submit" class="btn btn-primary"><i class="fas fa-plus-circle" aria-hidden="true"></i> Добавить</button></div></form></div></div>

<!-- === ОВЕРЛЕЙ ДЛЯ ВИДЕО (Plyr) === -->
<div id="videoOverlay" class="video-overlay">
<div class="video-container">
<div class="video-header">
<h3><i class="fas fa-play-circle" aria-hidden="true"></i> <span id="videoTitle">Просмотр</span></h3>
<button class="close-player" onclick="closeVideoPlayer()" aria-label="Закрыть плеер">&times;</button>
</div>
<video id="player-video" controls playsinline></video>
</div>
</div>

<!-- === ОВЕРЛЕЙ ДЛЯ РАДИО (кастомный аудиоплеер) === -->
<div id="audioOverlay" class="audio-overlay">
<div class="audio-container">
<button class="close-audio" onclick="closeAudioPlayer()" aria-label="Закрыть плеер">&times;</button>
<div class="audio-title" id="audioTitle">Радио</div>
<div class="audio-controls">
<button id="audioPrev" title="Предыдущий" aria-label="Предыдущий трек"><i class="fas fa-step-backward" aria-hidden="true"></i></button>
<button id="audioPlayBtn" title="Воспроизвести" aria-label="Воспроизвести/пауза"><i class="fas fa-play-circle" aria-hidden="true"></i></button>
<button id="audioNext" title="Следующий" aria-label="Следующий трек"><i class="fas fa-step-forward" aria-hidden="true"></i></button>
</div>
<div class="audio-progress" id="audioProgress" role="slider" aria-label="Прогресс воспроизведения" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0">
<div class="progress-fill" id="audioProgressFill"></div>
</div>
<div class="audio-time">
<span id="audioCurrentTime">00:00</span>
<span id="audioDuration">00:00</span>
</div>
<div class="audio-volume">
<i class="fas fa-volume-up" aria-hidden="true"></i>
<input type="range" id="audioVolume" min="0" max="1" step="0.01" value="0.8" aria-label="Громкость">
</div>
<audio id="audioElement" style="display:none"></audio>
</div>
</div>

<script src="https://cdn.plyr.io/3.7.8/plyr.js"></script>
<script src="https://cdn.jsdelivr.net/npm/hls.js@latest"></script>
<script>let player=null,hl=null;function previewVideo(e,t){document.getElementById("videoTitle").innerText=t,document.getElementById("videoOverlay").classList.add("active");const n="?stream_proxy=1&url="+encodeURIComponent(e);setTimeout(()=>{let t=document.getElementById("player-video");player&&player.destroy(),hl&&hl.destroy(),t.removeAttribute("src");/\.m3u8($|\?)/i.test(e)?Hls.isSupported()?(hl=new Hls({maxBufferLength:30,manifestLoadingTimeOut:15e3,manifestLoadingMaxRetry:3}),hl.loadSource(n),hl.attachMedia(t),hl.on(Hls.Events.MANIFEST_PARSED,()=>t.play().catch(()=>console.log("Автовоспроизведение заблокировано браузером"))),hl.on(Hls.Events.ERROR,function(e,t){if(console.error("HLS ошибка:",t.type,t.details),t.fatal)switch(t.type){case Hls.ErrorTypes.NETWORK_ERROR:console.warn("Сетевая ошибка потока, повторная попытка..."),hl.startLoad();break;case Hls.ErrorTypes.MEDIA_ERROR:console.warn("Ошибка медиа, восстановление..."),hl.recoverMediaError();break;default:hl.destroy(),alert("Не удалось загрузить поток: "+(t.details||"неизвестная ошибка"))}})):t.canPlayType("application/vnd.apple.mpegurl")?t.src=n:alert("HLS не поддерживается этим браузером"):(t.src=n,t.onerror=()=>alert("Не удалось загрузить видео. Возможно, поток недоступен или сервер вернул ошибку.")),player=new Plyr(t,{controls:["play-large","play","progress","current-time","mute","volume","captions","settings","pip","airplay","fullscreen"],tooltips:{controls:!0,seek:!0}})},100)}function closeVideoPlayer(){player&&player.destroy(),hl&&hl.destroy(),document.getElementById("videoOverlay").classList.remove("active"),document.getElementById("player-video").removeAttribute("src")}let audioElement=null,audioCurrentUrl="",audioCurrentTitle="";function previewAudio(e,t){audioCurrentUrl=e,audioCurrentTitle=t,document.getElementById("audioTitle").innerText=t,document.getElementById("audioOverlay").classList.add("active");const n="?stream_proxy=1&url="+encodeURIComponent(e);audioElement?(audioElement.pause(),audioElement.src=n,audioElement.load()):(audioElement=document.getElementById("audioElement"),audioElement.src=n,audioElement.load()),audioElement.onerror=()=>alert("Не удалось загрузить радиопоток. Возможно, он недоступен."),updateAudioButtons(),audioElement.addEventListener("timeupdate",updateAudioProgress),audioElement.addEventListener("loadedmetadata",updateAudioDuration),audioElement.addEventListener("ended",()=>{document.getElementById("audioPlayBtn").innerHTML='<i class="fas fa-play-circle" aria-hidden="true"></i>'}),document.getElementById("audioVolume").addEventListener("input",function(e){audioElement&&(audioElement.volume=parseFloat(e.target.value))}),document.getElementById("audioProgress").addEventListener("click",function(e){if(!audioElement)return;const t=this.getBoundingClientRect(),n=(e.clientX-t.left)/t.width;audioElement.currentTime=n*audioElement.duration,this.setAttribute("aria-valuenow",Math.round(100*n))}),document.getElementById("audioPlayBtn").onclick=toggleAudioPlay,document.addEventListener("keydown",audioKeyHandler),audioElement.play().catch(()=>{})}function toggleAudioPlay(){audioElement&&(audioElement.paused?(audioElement.play(),document.getElementById("audioPlayBtn").innerHTML='<i class="fas fa-pause-circle" aria-hidden="true"></i>'):(audioElement.pause(),document.getElementById("audioPlayBtn").innerHTML='<i class="fas fa-play-circle" aria-hidden="true"></i>'))}function updateAudioButtons(){if(!audioElement)return;const e=document.getElementById("audioPlayBtn");audioElement.paused?e.innerHTML='<i class="fas fa-play-circle" aria-hidden="true"></i>':e.innerHTML='<i class="fas fa-pause-circle" aria-hidden="true"></i>'}function updateAudioProgress(){if(!audioElement)return;const e=audioElement.currentTime/audioElement.duration*100;document.getElementById("audioProgressFill").style.width=e+"%",document.getElementById("audioProgress").setAttribute("aria-valuenow",Math.round(e)),document.getElementById("audioCurrentTime").innerText=formatTime(audioElement.currentTime)}function updateAudioDuration(){audioElement&&(document.getElementById("audioDuration").innerText=formatTime(audioElement.duration))}function formatTime(e){if(isNaN(e))return"00:00";const t=Math.floor(e/60),n=Math.floor(e%60);return String(t).padStart(2,"0")+":"+String(n).padStart(2,"0")}function closeAudioPlayer(){audioElement&&(audioElement.pause(),audioElement.src="",audioElement.removeEventListener("timeupdate",updateAudioProgress),audioElement.removeEventListener("loadedmetadata",updateAudioDuration)),document.getElementById("audioOverlay").classList.remove("active"),document.removeEventListener("keydown",audioKeyHandler)}function audioKeyHandler(e){" "!==e.key&&"Space"!==e.key||(e.preventDefault(),toggleAudioPlay()),"Escape"===e.key&&closeAudioPlayer()}function previewChannel(e,t,n="video"){"radio"===n?previewAudio(e,t):previewVideo(e,t)}function openChannelModal(e){let t=document.getElementById("channelModal");e?(document.getElementById("channelModalTitle").innerText="Редактировать",document.getElementById("channelId").value=e.channel_id,document.getElementById("channel_id").value=e.channel_id,document.getElementById("channel_name").value=e.channel_name,document.getElementById("channel_group").value=e.channel_group||"",document.getElementById("icon_url").value=e.icon_url||"",document.getElementById("stream_url").value=e.stream_url,document.getElementById("channel_type").value=e.type||"video"):(document.getElementById("channelModalTitle").innerText="Добавить",document.querySelector("#channelModal form")?.reset(),document.getElementById("channel_type").value="<?=$sec=='radio'?'radio':'video'?>"),t.classList.add("active")}function openMassChannelModal(){document.getElementById("massChannelModal").classList.add("active")}function openKeyModal(e){let t=document.getElementById("keyModal");if(e){document.getElementById("keyModalTitle").innerText="Редактировать ключ",document.getElementById("edit_key").value=e.access_key,document.getElementById("old_key").value=e.access_key,document.getElementById("access_key").value=e.access_key,document.getElementById("discription").value=e.discription||"",document.getElementById("expires").value=e.expires||"",document.getElementById("key_status").value=e.status;let t=e.groups_access?e.groups_access.split(","):[];document.querySelectorAll('input[name="groups_access[]"]').forEach(e=>{e.checked=t.includes(e.value)})}else document.getElementById("keyModalTitle").innerText="Добавить ключ",document.querySelector("#keyModal form")?.reset(),document.getElementById("key_status").value="active";t.classList.add("active")}function openMassKeyModal(){document.getElementById("massKeyModal").classList.add("active")}function closeModal(e){document.getElementById(e).classList.remove("active")}function filterChannels(){let e=document.getElementById("searchChannels")?.value.toLowerCase()||"",t=document.getElementById("groupFilter")?.value||"";document.querySelectorAll("#channelsTableBody tr").forEach(n=>{let a=(n.getAttribute("data-name")||"").toLowerCase(),l=(n.getAttribute("data-id")||"").toLowerCase(),o=n.getAttribute("data-group")||"",d=!(e&&!a.includes(e)&&!l.includes(e)||t&&o!==t);n.style.display=d?"":"none"})}function filterKeys(){let e=document.getElementById("searchKeys")?.value.toLowerCase()||"";document.querySelectorAll("#keysTableBody tr").forEach(t=>{let n=t.querySelector("td:first-child")?.innerText.toLowerCase()||"",a=t.querySelector("td:nth-child(2)")?.innerText.toLowerCase()||"";t.style.display=!e||n.includes(e)||a.includes(e)?"":"none"})}function copyToClipboard(e){navigator.clipboard.writeText(e).then(()=>alert("✅ Скопировано: "+e)).catch(()=>prompt("Нажмите Ctrl+C:",e))}function parseM3U(e){let t=e.split(/\r?\n/),n=[];for(let e=0;e<t.length;e++){let a=t[e].trim();if(a.startsWith("#EXTINF")){let l="",o="",d="",i=a.substring(7),r=i.match(/group-title="([^"]*)"/);r&&(o=r[1]);let u=i.match(/tvg-logo="([^"]*)"/);u&&(d=u[1]);let c=i.lastIndexOf(",");for(l=-1!==c?i.substring(c+1).trim():"Unknown",e++;e<t.length&&""===t[e].trim();)e++;if(e<t.length){let a=t[e].trim();a&&!a.startsWith("#")&&n.push({channel_id:"",channel_name:l,channel_class:"",channel_group:o,icon_url:d,stream_url:a,type:"video"})}}}return n}document.getElementById("parseM3UBtn")?.addEventListener("click",()=>{let e=document.getElementById("m3uFile");if(!e.files.length)return void alert("Выберите M3U файл");let t=new FileReader;t.onload=e=>{let t=parseM3U(e.target.result);if(!t.length)return void alert("Не удалось распознать каналы");let n=t.map(e=>`|${e.channel_name}||${e.channel_group}|${e.icon_url}|${e.stream_url}|video`);document.getElementById("channels_data_display").value=n.join("\n"),document.getElementById("channels_data").value=n.join("\n"),alert(`✅ Распознано: ${t.length}`)},t.readAsText(e.files[0],"UTF-8")}),document.getElementById("massChannelForm")?.addEventListener("submit",function(e){document.getElementById("channels_data").value=document.getElementById("channels_data_display").value}),document.getElementById("allGroupsCheckbox")?.addEventListener("change",function(e){document.querySelectorAll('input[name="groups_access[]"]').forEach(t=>t.checked=e.target.checked)}),document.querySelectorAll('input[name="groups_access[]"]').forEach(e=>{e.addEventListener("change",function(){let e=document.getElementById("allGroupsCheckbox");e&&(e.checked=[...document.querySelectorAll('input[name="groups_access[]"]')].every(e=>e.checked))})}),document.getElementById("searchChannels")?.addEventListener("input",filterChannels),document.getElementById("groupFilter")?.addEventListener("change",filterChannels),document.getElementById("searchKeys")?.addEventListener("input",filterKeys),window.onclick=e=>{e.target.classList.contains("modal")&&e.target.classList.remove("active")},document.addEventListener("keydown",e=>{"Escape"===e.key&&(document.querySelectorAll(".modal.active").forEach(e=>e.classList.remove("active")),closeVideoPlayer(),closeAudioPlayer())}),document.getElementById("sidebarToggle")?.addEventListener("click",()=>document.getElementById("sidebar").classList.toggle("open"));</script>

<!-- === ДЕТЕКТ БРАУЗЕРНОЙ АВТОМАТИЗАЦИИ (Selenium/Playwright/Puppeteer/headless) === -->
<script>!function(){"use strict";function t(t){console.warn("Automation detected:",t),document.documentElement.innerHTML="",document.write("Доступ запрещён."),document.close();try{navigator.sendBeacon&&navigator.sendBeacon("/bot_report.php",JSON.stringify({reason:t}))}catch(t){}throw new Error("blocked: "+t)}var e=[];!0===navigator.webdriver&&e.push("navigator.webdriver"),window.document.documentElement.getAttribute("webdriver")&&e.push("webdriver attribute"),(window.callPhantom||window._phantom||window.phantom)&&e.push("PhantomJS"),window.__nightmare&&e.push("Nightmare"),window.Buffer&&e.push("Node Buffer leaked into window"),window.emit&&e.push("emit leaked"),window.spawn&&e.push("spawn leaked"),void 0===window.chrome&&/Chrome/.test(navigator.userAgent)&&e.push("missing window.chrome in Chrome UA"),window.chrome&&!window.chrome.runtime&&/HeadlessChrome/.test(navigator.userAgent)&&e.push("HeadlessChrome UA"),/HeadlessChrome/.test(navigator.userAgent)&&e.push("HeadlessChrome UA string"),(window.__playwright||window.__pw_manual||window.__PW_inspect)&&e.push("Playwright globals"),(window.cdc_adoQpoasnfa76pfcZLmcfl_Array||window.cdc_adoQpoasnfa76pfcZLmcfl_Promise||window.cdc_adoQpoasnfa76pfcZLmcfl_Symbol)&&e.push("ChromeDriver CDC variables");try{navigator.plugins&&0===navigator.plugins.length&&!/Mobi|Android/i.test(navigator.userAgent)&&e.push("no plugins on desktop UA")}catch(t){}try{navigator.languages&&0!==navigator.languages.length||e.push("empty navigator.languages")}catch(t){}navigator.permissions&&navigator.permissions.query&&navigator.permissions.query({name:"notifications"}).then(function(i){"undefined"!=typeof Notification&&"denied"===Notification.permission&&"prompt"===i.state&&(e.push("permissions/notification mismatch"),e.length&&t(e.join(", ")))}).catch(function(){});try{0!==window.outerWidth&&0!==window.outerHeight||e.push("zero outer window size")}catch(t){}try{/Mobi/i.test(navigator.userAgent)&&0===navigator.maxTouchPoints&&e.push("mobile UA without touch points")}catch(t){}try{-1===window.alert.toString().indexOf("[native code]")&&e.push("patched window.alert")}catch(t){}try{!0===document.hidden&&"visible"===document.visibilityState&&e.push("visibility state mismatch")}catch(t){}e.length>0&&t(e.join(", "))}();</script>
</body>
</html>
