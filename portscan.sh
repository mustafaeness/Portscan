#!/usr/bin/env bash
############################################################################
# 	PORT SCAN BY NSNS
#	Can install to /usr/bin/ and it will run anywhere, saving the files 
# 	in the current working directory
############################################################################
set -euo pipefail

if [ -z "${1:-}" ]; then
	echo "fail... add an argument"
	echo " $0 <ip.add.re.ss> <hostname>(opt)"
	exit 1
fi
############################################################################
# 	SET VARIABLES TO BE USED THROUGHOUT THE SCRİPT
############################################################################

ip=$1
#host=$2
udpscanports="21,22,25,42,53,67,68,88,123,110,137,138,139,161,162,194,389,1512,5901,5900,6900"
scriptopts="default"
tcpresults="$(pwd)/tcp_${ip}.nmap"
udpresults="$(pwd)/udp_${ip}.nmap"
defresults="$(pwd)/enum_${ip}.nmap"
vulresults="$(pwd)/vuln_${ip}.nmap"

############################################################################
# 		TCP SCANNING
############################################################################
echo "Scanning TCP Ports"
if [ -f "$tcpresults" ]; then
	if [[ $(find "$tcpresults" -mtime +1 -print) ]]; then
		echo "Nmap Options: -T4 -Pn -p- -sS $ip -oN $tcpresults"
		nmap -T4 -Pn -p- -sS "$ip" -oN "$tcpresults"
	else
		echo "      -- Skipping"
	fi
else
	nmap -T4 -Pn -p- -sS "$ip" -oN "$tcpresults"
fi
opentcpports=$(grep -E '^[0-9]+/tcp[[:space:]]+open' "$tcpresults" | cut -d '/' -f 1 || true)
portcount=$(printf '%s\n' "$opentcpports" | grep -c . || true)
tports=""
tportsc=0
if [ "${portcount:-0}" -gt 0 ]; then
	tports=$(printf '%s\n' "$opentcpports" | paste -sd, -)
	tportsc=$portcount
fi
############################################################################
# 		UDP SCANNING
############################################################################
echo "Scanning UDP Ports"
if [ -f "$udpresults" ]; then
	if [[ $(find "$udpresults" -mtime +1 -print) ]]; then
		echo "Nmap Options: --max-retries 2 -T3 -p $udpscanports -sU $ip -oN $udpresults"
		nmap --max-retries 2 -T3 -p "$udpscanports" -sU "$ip" -oN "$udpresults"
	else
		echo "     -- Skipping"
	fi
else
	nmap --max-retries 2 -T3 -p "$udpscanports" -sU "$ip" -oN "$udpresults"
fi

openudpports=$(grep -E '^[0-9]+/udp[[:space:]]+open' "$udpresults" | grep -v filtered | cut -d '/' -f 1 || true)
portcount=$(printf '%s\n' "$openudpports" | grep -c . || true)
uports=""
uportsc=0
if [ "${portcount:-0}" -gt 0 ]; then
	uports=$(printf '%s\n' "$openudpports" | paste -sd, -)
	uportsc=$portcount
fi
if [ "$uportsc" -eq 0 ]; then
	if [ "$tportsc" -eq 0 ]; then
		echo "Something might be wrong..."
		echo "No ports are open"'!'
		exit 1;
	else
		allports="T:$tports"
	fi
else
	if [ "$tportsc" -eq 0 ]; then
		allports="U:$uports"
	else
		allports="U:$uports,T:$tports"
	fi
fi
############################################################################
# 		VERSİON SCANNİNG ALL PORTS
############################################################################
echo "Identified ports: $allports"
echo "Executing Full Enumaration Scan"
scanflags=""
if [ "$uportsc" -gt 0 ]; then
	scanflags+=" -sU"
fi
if [ "$tportsc" -gt 0 ]; then
	scanflags+=" -sS"
fi
if [ -f "$defresults" ]; then
	if [[ $(find "$defresults" -mtime +1 -print) ]]; then
		echo "Nmap Options: -T3 -Pn -p $allports$scanflags -sV $ip -oN $defresults"
		# shellcheck disable=SC2086
		nmap -T3 -Pn -p "$allports"$scanflags -sV "$ip" -oN "$defresults"
	else
		echo "	-- Skipping"
	fi
else
	# shellcheck disable=SC2086
	nmap -T3 -Pn -p "$allports"$scanflags -sV "$ip" -oN "$defresults"
fi
allopenports=$(grep open "$defresults" || true)
# | cut -d '/' -f 1)
lines=0
httpset="false"
smtpset="false"
snmpset="false"
dnsset="false"
vncset="false"
msrpc="false"
tftpset="false"
ftpset="false"
mssqlset="false"
smbset="false"
nfsset="false"
mysqlset="false"

while read -r line; do
	lines=$(($lines + 1))
	indport=$(echo "$line" | cut -d '/' -f 1)
	if [[ $line == *"http"* ]] && [ "$httpset" == "false" ]; then
		scriptopts+=",http-vuln*"
		httpset="true"
	fi
	if [[ $line == *"smtp"* ]] && [ "$smtpset" == "false" ]; then
		scriptopts+=",smtp-vuln*"
		smtpset="true"
	fi
	if [[ $line == *"domain"* ]] && [ "$dnsset" == "false" ]; then
		scriptopts+=",dns-*"
		dnsset="true"
	fi
	if [[ $line == *"snmp"* ]] && [ "$snmpset" == "false" ]; then
		scriptopts+=",snmp-info"
		snmpset="true"
	fi
	if [[ $line == *"vnc"* ]] && [ "$vncset" == "false" ]; then
		scriptopts+=",vnc-*"
		vncset="true"
	fi
	if [[ $line == *"msrpc"* ]] && [ "$msrpc" == "false" ]; then
		scriptopts+=",msrpc-enum.nse"
		msrpc="true"
	fi
	if [[ $line == *"tftp"* ]] && [ "$tftpset" == "false" ]; then
		scriptopts+=",tftp-enum.nse"
		tftpset="true"
	fi
	if [[ $line == *"ftp"* ]] && [ "$ftpset" == "false" ]; then
		scriptopts+=",ftp-*"
		ftpset="true"
	fi
	if [[ $line == *"ms-sql"* ]] && [ "$mssqlset" == "false" ]; then
		scriptopts+=",ms-sql-*"
		mssqlset="true"
	fi
	if [[ $line == *"microsoft-ds"* ]] && [ "$smbset" == "false" ]; then
		scriptopts+=",smb-vuln-*"
		smbset="true"
	fi
	case $indport in
		2049)
			if [ "$nfsset" == "false" ]; then
				scriptopts+=",nfs-*"
				nfsset="true"
			fi
			;;
		3306)
			if [ "$mysqlset" == "false" ]; then
				scriptopts+=",mysql-*"
				mysqlset="true"
			fi
			;;
		*)
			;;
	esac
done <<< "$allopenports"
echo "Performing aggressive vulnerability scan"
if [ -f "$vulresults" ]; then
	if [[ $(find "$vulresults" -mtime +1 -print) ]]; then
		echo "Nmap Options: -T3 -Pn -p $allports$scanflags -sV --script=$scriptopts $ip -oN $vulresults"
		# shellcheck disable=SC2086
		nmap -T3 -Pn -p "$allports"$scanflags -sV --script="$scriptopts" "$ip" -oN "$vulresults"
	else
		echo "	-- Skipping rescan"
	fi
else
	# shellcheck disable=SC2086
	nmap -T3 -Pn -p "$allports"$scanflags -sV --script="$scriptopts" "$ip" -oN "$vulresults"
fi
clear
cat "$vulresults"