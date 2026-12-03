local match = require "match"
local nmap = require "nmap"
local shortport = require "shortport"
local stdnse = require "stdnse"
local tls = require "tls"

-- Version: 2026-12-03
description = [[
Audits direct SSL/TLS: SSLv2, SSLv3, TLS 1.0 through 1.3, cipher suites,
compression, server preference and key-exchange groups.
Reports sni_requested explicitly; SSLv2/SSLv3 probes do not send SNI.
Post-Quantum Cryptography is True after a completed TLS 1.3 handshake with a PQ group.

Scanning agent requirements for post-quantum confirmation
Every Nmap agent running this audit needs the OpenSSL CLI 3.5.0 or later and
the timeout command with -k support on its service PATH. OpenSSL 3.5.0 added
native TLS support for ML-KEM and the hybrid groups X25519MLKEM768,
SecP256r1MLKEM768 and SecP384r1MLKEM1024. Group availability depends on the
agent's build and active providers. Run these checks on each agent.
  openssl version
  openssl list -tls1_3 -tls-groups

After group selection, the agent runs openssl s_client on POSIX to confirm the
exact group on the same IP, port and SNI. If the server selects a PQ group and
the agent cannot complete a handshake with any selected PQ group, the verdict
is Unknown. This includes a missing executable or an unsupported local group.
False requires a requested SNI and conclusive rejections for all catalogue
PQ groups. Unknown covers missing SNI without a positive result, incomplete
probes and ambiguous failures. An IP-only positive refers to its default service.
Loads the installed Nmap ssl-enum-ciphers and sslv2 scripts for suite discovery.
Enumerates TLS key-exchange groups by offering one group per connection.
TLS 1.3 uses an empty key_share and validates the server's HelloRetryRequest.
TLS 1.2 offers ECDHE suites and reads the named curve in ServerKeyExchange.
The header lists positively observed protocol versions and the requested SNI.
The details table contains the per-version
records, findings and probe metadata. In full mode each version contains
cipher_suites and groups lists. Group
records contain suite_name (TLS group name),
group_id (IANA NamedGroup), PostQuantic ("True" for pure and hybrid ML-KEM, "False"
for classical groups), status and evidence. PostQuantic classifies the group,
not server support: check status separately. Use Nmap -oX for structured output.
Reports accepted, rejected (TLS alert), or unknown with evidence for each probe.
Acceptance means the server selected the group, not a completed/authenticated
handshake. Rejection applies to this ClientHello, not every possible TLS setup.
Tests a finite catalogue, not every registered group. TLS 1.2 FFDHE and hybrid
probes are skipped. Direct TLS only; STARTTLS/RDP upgrades are not implemented.
Default mode is full; mode=groups only runs the group probes.
Missing protocol evidence remains unknown. This is cryptographic inventory,
not a complete vulnerability scan. Certificates are handled by a separate NSE.
PostQuantic for TLS 1.3 cipher records describes the observed exchange, not
an inherent property of AES/ChaCha20. Unknown is used when evidence is absent.
(c) CIRCL, 2026.
]]
author = "CIRCL"
license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
categories = {"discovery", "intrusive"}
portrule = shortport.ssl

---
-- @usage nmap -Pn -sT -p443 --script /absolute/path/cipher-audit.nse <host>
-- @args cipher-audit.mode full (default) or groups. Full mode makes many TLS connections.
-- @args cipher-audit.groups Comma-separated list or NSE array of catalogue names.
-- Default: X25519, X448, secp256r1, secp384r1, secp521r1, ffdhe2048,
-- ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192 and the pure/hybrid ML-KEM
-- groups with IANA IDs 512..514 and 4585..4591.
-- @args cipher-audit.versions TLSv1.2,TLSv1.3 (default both).
-- @args cipher-audit.timeout Group/legacy probe timeout in milliseconds (default 3000).
-- Installed suite engines use their own Nmap timeouts; use --script-timeout
-- to bound the complete audit.
-- @args tls.servername SNI name; defaults to the target hostname.

local catalogue = {
  {"X25519",29,true}, {"X448",30,true}, {"secp256r1",23,true},
  {"secp384r1",24,true}, {"secp521r1",25,true},
  {"ffdhe2048",256}, {"ffdhe3072",257}, {"ffdhe4096",258},
  {"ffdhe6144",259}, {"ffdhe8192",260},
  {"X25519MLKEM768",4588,false,true}, {"SecP256r1MLKEM768",4587,false,true},
  {"SecP384r1MLKEM1024",4589,false,true},
  {"MLKEM512",512,false,true}, {"MLKEM768",513,false,true},
  {"MLKEM1024",514,false,true}, {"SecP256r1MLKEM512",4585,false,true},
  {"MLKEM512X25519",4586,false,true}, {"curveSM2MLKEM768",4590,false,true},
  {"MLKEM1024X448",4591,false,true},
}
-- Wire IDs identify groups. Resolve exact names only when the upstream suite
-- engine supplies a label instead of the two-byte NamedGroup.
local group_by_id, id_by_name = {}, {ecdh_x25519=29, ecdh_x448=30, prime256v1=23}
local group_names = {}
for _,group in ipairs(catalogue) do
  local name, id = group[1], group[2]
  group_by_id[id] = group
  id_by_name[name:lower()] = id
  group_names[#group_names+1] = name
end
local function lookup_group(value)
  if type(value)=="number" then return group_by_id[value] end
  if type(value)~="string" then return nil end
  local id = id_by_name[value:lower()]
  if not id and (value:match("^%d+$") or value:match("^0[xX]%x+$")) then
    id = tonumber(value)
  end
  return group_by_id[id]
end
local hrr_random = stdnse.fromhex(
  "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
local tls12_ciphers = {}
for name in pairs(tls.CIPHERS) do
  if name:match("^TLS_ECDHE_RSA_WITH_") or name:match("^TLS_ECDHE_ECDSA_WITH_") then
    tls12_ciphers[#tls12_ciphers+1]=name
  end
end
table.sort(tls12_ciphers)

local function verdict(status, evidence)
  local r=stdnse.output_table()
  r.status=status
  r.evidence=evidence
  return r
end

local function server_hello(body)
  if #body<38 then error("truncated ServerHello") end
  local sidlen=body:byte(35)
  local pos=36+sidlen
  if pos+2>#body then error("truncated ServerHello session/cipher") end
  local cipher=string.unpack(">I2",body,pos)
  pos=pos+3
  local extensions={}
  if pos<=#body then
    if pos+1>#body then error("truncated extensions length") end
    local size=string.unpack(">I2",body,pos)
    pos=pos+2
    if pos+size-1~=#body then error("invalid extensions length") end
    while pos<=#body do
      if pos+3>#body then error("truncated extension") end
      local kind,len=string.unpack(">I2I2",body,pos)
      pos=pos+4
      if pos+len-1>#body or extensions[kind] then error("invalid extension") end
      extensions[kind]=body:sub(pos,pos+len-1)
      pos=pos+len
    end
  end
  return {version=string.unpack(">I2",body), random=body:sub(3,34),
    cipher=cipher, extensions=extensions}
end

local function hello_verdict(hello, version, id)
  if version=="TLSv1.3" then
    if hello.cipher~=0x1301 and hello.cipher~=0x1302 and hello.cipher~=0x1303 then
      return verdict("unknown","server selected unoffered TLS 1.3 cipher")
    end
    if hello.version~=0x0303 or hello.extensions[43]~="\3\4" then
      return verdict("unknown","server did not select TLS 1.3")
    end
    if hello.random~=hrr_random then
      return verdict("unknown","expected HelloRetryRequest for empty key_share")
    end
    local share=hello.extensions[51]
    if not share or #share~=2 then return verdict("unknown","missing/invalid selected group") end
    local selected=string.unpack(">I2",share)
    if selected~=id then return verdict("unknown","server selected unoffered group "..selected) end
    return verdict("accepted","HelloRetryRequest selected group "..selected)
  elseif hello.version~=0x0303 or hello.extensions[43] then
    return verdict("unknown","server did not select TLS 1.2")
  end
  local offered=false
  for _,name in ipairs(tls12_ciphers) do
    if tls.CIPHERS[name]==hello.cipher then offered=true; break end
  end
  if not offered then return verdict("unknown","server selected unoffered ECDHE cipher") end
end

local function ske_verdict(body,id)
  if #body<4 or body:byte(1)~=3 then return verdict("unknown","invalid named-curve ServerKeyExchange") end
  local selected=string.unpack(">I2",body,2)
  local keylen=body:byte(4)
  if keylen==0 or #body<4+keylen+4 then return verdict("unknown","truncated ServerKeyExchange") end
  local siglen=string.unpack(">I2",body,4+keylen+3)
  if #body~=4+keylen+4+siglen then return verdict("unknown","invalid signature length") end
  if selected~=id then return verdict("unknown","server selected unoffered group "..selected) end
  return verdict("accepted","TLS 1.2 ServerKeyExchange selected group "..selected)
end

local function exact(socket,size)
  local ok,data=socket:receive_buf(match.numbytes(size),true)
  if not ok then error("read failed: "..tostring(data),0) end
  return data
end

local function read_selection(socket,version,id,deadline)
  local pending,total,hello="",0,nil
  for _=1,32 do
    local remaining=deadline-nmap.clock_ms()
    if remaining<=0 then return verdict("unknown","probe timeout") end
    socket:set_timeout(remaining)
    local header=exact(socket,5)
    local kind,major,minor,length=string.unpack(">BBBI2",header)
    if major~=3 or minor>3 or length==0 or length>18432 then
      return verdict("unknown","invalid TLS record")
    end
    total=total+length
    if total>262144 then return verdict("unknown","response limit exceeded") end
    remaining=deadline-nmap.clock_ms()
    if remaining<=0 then return verdict("unknown","probe timeout") end
    socket:set_timeout(remaining)
    local data=exact(socket,length)
    if kind==21 then
      if #data<2 then return verdict("unknown","truncated TLS alert") end
      local level,code=data:byte(1,2)
      local result=verdict(level==2 and "rejected" or "unknown", "TLS alert "..code.." (ClientHello not accepted)")
      result.alert_code=code
      return result
    elseif kind==22 then
      pending=pending..data
      while #pending>=4 do
        local typ,len=string.unpack(">BI3",pending)
        if len>262144 then return verdict("unknown","handshake message too large") end
        if #pending<4+len then break end
        local body=pending:sub(5,4+len)
        pending=pending:sub(5+len)
        if typ==2 then
          if hello then return verdict("unknown","duplicate ServerHello") end
          hello=server_hello(body)
          if id==nil then
            if hello.version==tls.PROTOCOLS[version] then
              return verdict("accepted","ServerHello selected "..version)
            end
            return verdict("unknown","server selected a different protocol version")
          end
          local result=hello_verdict(hello,version,id)
          if result then return result end
        elseif typ==12 and version=="TLSv1.2" and hello then
          return ske_verdict(body,id)
        elseif typ==14 then return verdict("unknown","no group in server handshake") end
      end
    elseif kind~=20 then return verdict("unknown","unexpected TLS record type "..kind) end
  end
  return verdict("unknown","record limit exceeded")
end

local function probe(host,port,version,group,timeout,servername)
  local socket=nmap.new_socket()
  local ok,result=pcall(function()
    local extensions={
      elliptic_curves=string.pack(">I2I2",2,group[2]),
      ec_point_formats=tls.EXTENSION_HELPERS.ec_point_formats({"uncompressed"}),
    }
    if servername then extensions.server_name=tls.EXTENSION_HELPERS.server_name(servername) end
    if version=="TLSv1.3" then
      extensions.supported_versions="\2\3\4"
      extensions.key_share="\0\0"
    end
    local hello=tls.client_hello({protocol=version,record_protocol=version,
      ciphers=version=="TLSv1.2" and tls12_ciphers or nil,extensions=extensions})
    local deadline=nmap.clock_ms()+timeout
    socket:set_timeout(timeout)
    local connected,err=socket:connect(host,port,"tcp")
    if not connected then return verdict("unknown","connect failed: "..tostring(err)) end
    local sent,senderr=socket:send(hello)
    if not sent then return verdict("unknown","send failed: "..tostring(senderr)) end
    return read_selection(socket,version,group[2],deadline)
  end)
  socket:close()
  if not ok then return verdict("unknown",tostring(result)) end
  return result
end

-- Prefer the current argument prefix; accept existing scan profiles too.
local function audit_arg(name)
  local value=stdnse.get_script_args("cipher-audit."..name)
  if value~=nil then return value end
  value=stdnse.get_script_args("cypher-audit."..name)
  if value~=nil then return value end
  return stdnse.get_script_args("cypher-list."..name)
end

local function list_arg(name,default)
  local value=audit_arg(name)
  if value==nil then return default end
  if type(value)=="table" then return value end
  local list={}
  for item in tostring(value):gmatch("[^,]+") do list[#list+1]=item:match("^%s*(.-)%s*$") end
  return list
end

-- Only fixed, locally installed Nmap scripts are loaded; no user-supplied path.
local function installed_script(name,host,port)
  local path=nmap.fetchfile("scripts/"..name..".nse")
  if not path then return nil,"Nmap script missing: "..name end
  local env=setmetatable({SCRIPT_NAME=name,SCRIPT_PATH=path}, {__index=_ENV})
  local chunk,err=loadfile(path,"t",env)
  if not chunk then return nil,tostring(err) end
  local ok,result=pcall(function()
    chunk()
    return env.action(host,port)
  end)
  if not ok then return nil,tostring(result) end
  -- outlib.sorted_by_key returns a pairs-only view, not an indexable table.
  if type(result)=="table" then
    local indexed={}
    for key,value in pairs(result) do indexed[key]=value end
    return indexed
  end
  return result
end

local function legacy_probe(host,port,version,timeout)
  local socket=nmap.new_socket()
  local ok,result=pcall(function()
    local name=tls.servername(host)
    local extensions={}
    if name and version~="SSLv3" then
      extensions.server_name=tls.EXTENSION_HELPERS.server_name(name)
    end
    local hello=tls.client_hello({protocol=version,record_protocol=version,extensions=extensions})
    local deadline=nmap.clock_ms()+timeout
    socket:set_timeout(timeout)
    local connected,err=socket:connect(host,port,"tcp")
    if not connected then return verdict("unknown","connect failed: "..tostring(err)) end
    local sent,senderr=socket:send(hello)
    if not sent then return verdict("unknown","send failed: "..tostring(senderr)) end
    return read_selection(socket,version,nil,deadline)
  end)
  socket:close()
  if not ok then return verdict("unknown",tostring(result)) end
  return result
end

local function full_audit(host,port,out)
  local warnings={}
  local function warn(code,detail)
    warnings[#warnings+1]={code=code,detail=detail}
  end
  local suite_results,suite_error=installed_script("ssl-enum-ciphers",host,port)
  local ssl2,ssl2_error=installed_script("sslv2",host,port)
  local protocols={"SSLv2","SSLv3","TLSv1.0","TLSv1.1","TLSv1.2","TLSv1.3"}
  for index,version in ipairs(protocols) do
    local group_records=out[version] or {}
    local section=stdnse.output_table()
    out[version]=section
    section.sni_requested=index<=2 and "none" or out.sni_requested
    section.status="unknown"
    section.evidence="No positive protocol evidence; not proof of disabled protocol"
    section.legacy=index<=4 and "True" or "False"
    section.cipher_suites={}
    section.groups=group_records
    local source=version=="SSLv2" and ssl2 or (suite_results and suite_results[version])
    if version=="SSLv2" and ssl2 then
      section.status="accepted"
      section.evidence="SSLv2 ServerHello"
      if type(ssl2.ciphers)=="table" then
        for _,name in ipairs(ssl2.ciphers) do
          section.cipher_suites[#section.cipher_suites+1]={suite_name=name,
            PostQuantic="False",status="accepted"}
        end
      end
    elseif version~="SSLv2" and source and type(source.ciphers)=="table" then
      if #source.ciphers>0 then
        section.status="accepted"
        section.evidence="Cipher suites selected by server"
      end
      for _,cipher in ipairs(source.ciphers) do
        local row=stdnse.output_table()
        row.suite_name=cipher.name
        local group=lookup_group(cipher.kex_info)
        if group then
          row.group_id=group[2]
          row.group_name=group[1]
        end
        if version=="TLSv1.3" and not group then
          row.PostQuantic="Unknown"
        else
          row.PostQuantic=(version=="TLSv1.3" and group[4]) and "True" or "False"
        end
        row.status="accepted"
        row.key_exchange=cipher.kex_info or "unknown"
        row.strength=cipher.strength or "unknown"
        section.cipher_suites[#section.cipher_suites+1]=row
        if cipher.name:find("RC4",1,true) or cipher.name:find("3DES",1,true)
          or cipher.name:find("DES_",1,true) or cipher.name:find("EXPORT",1,true)
          or cipher.name:find("NULL",1,true) or cipher.name:find("anon",1,true) then
          warn("weak_cipher",version..": "..cipher.name)
        end
        if cipher.name:match("^TLS_RSA_WITH_") then
          warn("no_forward_secrecy",version..": "..cipher.name)
        end
      end
      section.compression=source.compressors or (version=="TLSv1.3" and {"NULL (required by TLS 1.3)"} or {"unknown"})
      section.cipher_preference=source["cipher preference"] or "unknown"
      section.cipher_preference_error=source["cipher preference error"]
      section.nmap_warnings=source.warnings
      for _,compression in ipairs(source.compressors or {}) do
        if compression~="NULL" then warn("tls_compression",version..": "..compression) end
      end
    end
    for _,g in ipairs(group_records) do
      if g.status=="accepted" and section.status~="accepted" then
        section.status="accepted"
        section.evidence=g.evidence
      end
    end
    if section.status=="unknown" and index>=2 and index<=4 then
      local result=legacy_probe(host,port,version,
        tonumber(audit_arg("timeout") or 3000))
      section.status=result.status
      section.evidence=result.evidence
    end
    if section.status=="accepted" and index<=4 then warn("legacy_protocol",version.." accepted") end
  end
  out.engines={cipher_suites=suite_error or (suite_results and "completed" or "no positive result"),
    sslv2=ssl2_error or (ssl2 and "completed" or "no positive result")}
  out.findings=warnings
  out.assessment="Inventory and heuristic findings only; no CVE probes or overall security grade"
end

-- The Nmap TLS socket API does not expose a forced NamedGroup. Constrain the
-- second connection to TLS 1.3 and a single group from our own catalogue.
local function confirm_group(host, port, servername, group, timeout)
  local ip=host.ip
  if package.config:sub(1,1)~="/" or not io.popen then return "unavailable" end
  if type(ip)~="string" or not ip:match("^[%x:.]+$") then return "unavailable" end
  if servername and (type(servername)~="string" or #servername>253
    or not servername:match("^[%w][%w.-]*$")) then return "unavailable" end
  local address=ip:find(":",1,true) and ("["..ip.."]") or ip
  local sni=servername and ("-servername "..servername) or "-noservername"
  local command=string.format(
    "LC_ALL=C timeout -k 1 %.3fs openssl s_client -brief -tls1_3 -groups %s -connect %s:%d %s </dev/null 2>&1",
    timeout/1000,group[1],address,port.number,sni)
  local pipe=io.popen(command,"r")
  if not pipe then return "unavailable" end
  local output=pipe:read(16384) or ""
  local ok,_,code=pipe:close()
  if code==124 or code==137 then return "timeout" end
  if code==126 or code==127 then return "unavailable" end
  if not ok then return "unconfirmed" end
  output="\n"..output:gsub("\r\n","\n").."\n"
  local negotiated=lookup_group(output:match("\nNegotiated TLS1%.3 group: ([%w_-]+)\n"))
  if negotiated==group and output:find("\nCONNECTION ESTABLISHED\n",1,true)
    and output:find("\nProtocol version: TLSv1.3\n",1,true) then
    return "completed"
  end
  return "unconfirmed"
end

local function confirm_selections(section,mode,host,port,servername,timeout)
  if not section then return end
  local results={}
  local function confirm(row)
    if row.PostQuantic~="True" or row.status~="accepted" then return end
    local group=group_by_id[row.group_id]
    if not group then return end
    if not results[row.group_id] then
      local ok,status=pcall(confirm_group,host,port,servername,group,timeout)
      results[row.group_id]=ok and status or "unavailable"
    end
    -- This validates the group in a separate connection, independently of the
    -- particular cipher suite that led the upstream engine to report it.
    row.group_handshake=results[row.group_id]
  end
  for _,row in ipairs(mode=="groups" and section or section.groups or {}) do confirm(row) end
  for _,row in ipairs(section.cipher_suites or {}) do confirm(row) end
end

local function post_quantum_ready(out,mode)
  local section=out["TLSv1.3"]
  if not section then return "Unknown" end
  local groups=mode=="groups" and section or section.groups
  local tls13_accepted=section.status=="accepted"
  local selected_pq=false
  for _,suite in ipairs(section.cipher_suites or {}) do
    if suite.PostQuantic=="True" and suite.status=="accepted" then
      if suite.group_handshake=="completed" then return "True" end
      selected_pq=true
    end
  end
  local rejections={}
  for _,group in ipairs(groups or {}) do
    if group.status=="accepted" then
      if group.PostQuantic=="True" then
        if group.group_handshake=="completed" then return "True" end
        selected_pq=true
      end
      tls13_accepted=true
    elseif group.status=="rejected" then
      rejections[group.group_id]=group.alert_code
    end
  end
  if selected_pq or not out.sni_requested or out.sni_requested=="none" then return "Unknown" end
  -- Compare a group-specific failure against a working TLS 1.3 probe.
  -- If TLS 1.3 never worked, require an explicit protocol_version alert.
  local expected_alert=tls13_accepted and 40 or 70
  for _,group in ipairs(catalogue) do
    if group[4] and rejections[group[2]]~=expected_alert then return "Unknown" end
  end
  return "False"
end

local function report(details,mode,servername)
  local versions={}
  for _,version in ipairs({"SSLv2","SSLv3","TLSv1.0","TLSv1.1","TLSv1.2","TLSv1.3"}) do
    local section=details[version]
    if section then
      local accepted=section.status=="accepted"
      if mode=="groups" then
        for _,group in ipairs(section) do
          if group.status=="accepted" then accepted=true; break end
        end
      end
      if accepted then versions[#versions+1]=version end
    end
  end
  local header=stdnse.output_table()
  header["Post-Quantum Cryptography"]=post_quantum_ready(details,mode)
  header.tls_supported=#versions>0 and table.concat(versions,", ") or "Unknown"
  header.sni_requested=servername or "none"
  details.sni_requested=nil -- already shown in the header and per version
  header.details=details
  return header
end

action=function(host,port)
  local mode=audit_arg("mode") or "full"
  if mode~="full" and mode~="groups" then return stdnse.format_output(false,"mode must be full or groups") end
  local groups,seen={},{}
  for _,name in ipairs(list_arg("groups",group_names)) do
    local g=lookup_group(name)
    if not g then return stdnse.format_output(false,"Unknown catalogue group: "..tostring(name)) end
    if not seen[g[1]] then groups[#groups+1]=g; seen[g[1]]=true end
  end
  local versions=list_arg("versions",{"TLSv1.2","TLSv1.3"})
  for _,v in ipairs(versions) do
    if v~="TLSv1.2" and v~="TLSv1.3" then return stdnse.format_output(false,"Invalid TLS version") end
  end
  local timeout=tonumber(audit_arg("timeout") or 3000)
  if not timeout or timeout<100 or timeout>30000 then return stdnse.format_output(false,"timeout must be 100..30000 milliseconds") end
  if #groups==0 or #versions==0 then return stdnse.format_output(false,"Empty group/version list") end
  local out=stdnse.output_table()
  local servername=tls.servername(host)
  out.sni_requested=servername or "none"
  out.mode=mode
  out.scope="Direct TLS; finite group catalogue; selected PQ groups checked by a separate TLS 1.3 handshake"
  for _,version in ipairs(versions) do
    local section={}
    out[version]=section
    for _,g in ipairs(groups) do
      local result
      if version=="TLSv1.2" and not g[3] then
        result=verdict("not_tested","TLS 1.2 probe only covers ECDHE groups")
      else result=probe(host,port,version,g,timeout,servername) end
      local entry=stdnse.output_table()
      entry.suite_name=g[1]
      entry.group_name=g[1]
      entry.group_id=g[2]
      entry.PostQuantic=g[4] and "True" or "False"
      entry.status=result.status
      entry.evidence=result.evidence
      if result.alert_code then entry.alert_code=result.alert_code end
      section[#section+1]=entry
    end
  end
  if mode=="full" then full_audit(host,port,out) end
  confirm_selections(out["TLSv1.3"],mode,host,port,servername,timeout)
  return report(out,mode,servername)
end
