package com.conex.openwrt

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.JSch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.util.Properties

data class RouterConfig(
    val host: String = "192.168.1.1",
    val port: Int = 22,
    val username: String = "root",
    val password: String = ""
)

data class ClientDevice(
    val mac: String,
    val ip: String,
    val hostname: String,
    val isOnline: Boolean,
    val isBlocked: Boolean
)

data class RouterStats(
    val uptime: String = "--",
    val load: String = "--",
    val ramPercent: Int = 0,
    val latencyMs: Long = 0,
    val ruleMacFound: Boolean = false,
    val ruleDnsFound: Boolean = false
)

class OpenWrtManager {

    private suspend fun execCommand(config: RouterConfig, command: String): String =
        withContext(Dispatchers.IO) {
            val jsch = JSch()
            val session = jsch.getSession(config.username, config.host, config.port)
            session.setPassword(config.password)
            val props = Properties().apply {
                put("StrictHostKeyChecking", "no")
            }
            session.setConfig(props)
            session.connect(7000)

            try {
                val channel = session.openChannel("exec") as ChannelExec
                channel.setCommand(command)
                val out = ByteArrayOutputStream()
                channel.outputStream = out
                channel.connect(6000)

                while (!channel.isClosed) {
                    Thread.sleep(50)
                }
                channel.disconnect()
                out.toString("UTF-8")
            } finally {
                session.disconnect()
            }
        }

    suspend fun fetchDashboardAndClients(config: RouterConfig): Pair<RouterStats, List<ClientDevice>> {
        val start = System.currentTimeMillis()
        val script = """
            echo "===UPTIME==="
            cat /proc/uptime 2>/dev/null
            echo "===LOAD==="
            cat /proc/loadavg 2>/dev/null
            echo "===MEM==="
            free 2>/dev/null | awk '/Mem:/ {if ($2>0) printf "%d", ($3/$2)*100; else print 0}'
            echo ""
            echo "===RULES==="
            uci -q get firewall.bloqueo_mac.name && echo "HAS_MAC_RULE=1" || echo "HAS_MAC_RULE=0"
            uci -q get firewall.bloqueo_dns_mac.name && echo "HAS_DNS_RULE=1" || echo "HAS_DNS_RULE=0"
            echo "MAC_LIST_START"
            uci -q get firewall.bloqueo_mac.src_mac
            echo "MAC_LIST_END"
            echo "DNS_LIST_START"
            uci -q get firewall.bloqueo_dns_mac.src_mac
            echo "DNS_LIST_END"
            echo "===LEASES==="
            cat /tmp/dhcp.leases 2>/dev/null
            echo "===ARP==="
            cat /proc/net/arp 2>/dev/null
            echo "===NEIGH==="
            ip neigh 2>/dev/null
        """.trimIndent()

        val raw = execCommand(config, script)
        val latency = System.currentTimeMillis() - start
        val sections = parseSections(raw)

        val uptimeSec = sections["UPTIME"]?.trim()?.split(" ")?.firstOrNull()?.toDoubleOrNull()?.toLong() ?: 0L
        val days = uptimeSec / 86400
        val hours = (uptimeSec % 86400) / 3600
        val mins = (uptimeSec % 3600) / 60
        val uptimeStr = "${days}d %02d:%02d".format(hours, mins)

        val loadParts = sections["LOAD"]?.trim()?.split(" ") ?: emptyList()
        val loadStr = if (loadParts.size >= 3) "${loadParts[0]} ${loadParts[1]} ${loadParts[2]}" else "--"
        val ramPct = sections["MEM"]?.trim()?.toIntOrNull() ?: 0

        val rulesBlock = sections["RULES"] ?: ""
        val ruleMacFound = rulesBlock.contains("HAS_MAC_RULE=1")
        val ruleDnsFound = rulesBlock.contains("HAS_DNS_RULE=1")

        val blockedMacs = mutableSetOf<String>()
        val macSection = extractBetween(rulesBlock, "MAC_LIST_START", "MAC_LIST_END")
        val dnsSection = extractBetween(rulesBlock, "DNS_LIST_START", "DNS_LIST_END")

        "$macSection $dnsSection"
            .split(Regex("\\s+"))
            .map { it.trim().trim('\'', '"').uppercase() }
            .filter { isValidMac(it) }
            .forEach { blockedMacs.add(it) }

        val devicesMap = linkedMapOf<String, ClientDevice>()

        sections["LEASES"]?.lines()?.forEach { line ->
            val p = line.trim().split(Regex("\\s+"))
            if (p.size >= 3) {
                val mac = p[1].uppercase()
                val ip = p[2]
                val host = if (p.size >= 4 && p[3] != "*" && p[3].isNotBlank()) p[3] else "Dispositivo DHCP"
                if (isValidMac(mac)) {
                    devicesMap[mac] = ClientDevice(
                        mac = mac,
                        ip = ip,
                        hostname = host,
                        isOnline = false,
                        isBlocked = blockedMacs.contains(mac)
                    )
                }
            }
        }

        sections["ARP"]?.lines()?.drop(1)?.forEach { line ->
            val p = line.trim().split(Regex("\\s+"))
            if (p.size >= 4) {
                val ip = p[0]
                val mac = p[3].uppercase()
                if (isValidMac(mac) && mac != "00:00:00:00:00:00") {
                    val existing = devicesMap[mac]
                    devicesMap[mac] = ClientDevice(
                        mac = mac,
                        ip = if (ip.isNotBlank() && ip != "0.0.0.0") ip else (existing?.ip ?: "Sin IP"),
                        hostname = existing?.hostname ?: "Cliente LAN",
                        isOnline = true,
                        isBlocked = blockedMacs.contains(mac)
                    )
                }
            }
        }

        sections["NEIGH"]?.lines()?.forEach { line ->
            val p = line.trim().split(Regex("\\s+"))
            val llIdx = p.indexOfFirst { it.equals("lladdr", ignoreCase = true) }
            if (p.isNotEmpty() && llIdx != -1 && llIdx + 1 < p.size) {
                val ip = p[0]
                val mac = p[llIdx + 1].uppercase()
                val state = p.lastOrNull()?.uppercase() ?: ""
                val active = state in listOf("REACHABLE", "DELAY", "STALE", "PROBE", "PERMANENT")
                if (isValidMac(mac) && ip.contains(".")) {
                    val existing = devicesMap[mac]
                    devicesMap[mac] = ClientDevice(
                        mac = mac,
                        ip = ip,
                        hostname = existing?.hostname ?: "Cliente LAN",
                        isOnline = active || (existing?.isOnline == true),
                        isBlocked = blockedMacs.contains(mac)
                    )
                }
            }
        }

        for (bMac in blockedMacs) {
            if (!devicesMap.containsKey(bMac)) {
                devicesMap[bMac] = ClientDevice(
                    mac = bMac,
                    ip = "Sin IP activa",
                    hostname = "Bloqueado en Firewall",
                    isOnline = false,
                    isBlocked = true
                )
            }
        }

        val sortedList = devicesMap.values.sortedWith(
            compareByDescending<ClientDevice> { it.isBlocked }
                .thenByDescending { it.isOnline }
                .thenBy { it.hostname.lowercase() }
        )

        val stats = RouterStats(
            uptime = uptimeStr,
            load = loadStr,
            ramPercent = ramPct,
            latencyMs = latency,
            ruleMacFound = ruleMacFound,
            ruleDnsFound = ruleDnsFound
        )

        return stats to sortedList
    }

    suspend fun setMacBlocked(config: RouterConfig, mac: String, block: Boolean): Result<Unit> =
        runCatching {
            val cleanMac = mac.trim().uppercase()
            require(isValidMac(cleanMac)) { "MAC inválida: $cleanMac" }
            val mode = if (block) "BLOCK" else "UNBLOCK"

            val cmd = """
                MAC="$cleanMac"
                MODE="$mode"
                for sec in firewall.bloqueo_mac firewall.bloqueo_dns_mac; do
                    uci -q get "${'$'}sec" >/dev/null 2>&1 || continue
                    cur=$(uci -q get "${'$'}sec.src_mac" 2>/dev/null)
                    updated=""
                    for item in ${'$'}cur; do
                        clean_item=$(echo "${'$'}item" | tr 'a-f' 'A-F' | tr -d "'\"")
                        if [ -n "${'$'}clean_item" ] && [ "${'$'}clean_item" != "${'$'}MAC" ]; then
                            if [ -z "${'$'}updated" ]; then
                                updated="${'$'}clean_item"
                            else
                                updated="${'$'}updated ${'$'}clean_item"
                            fi
                        fi
                    done
                    if [ "${'$'}MODE" = "BLOCK" ]; then
                        if [ -z "${'$'}updated" ]; then
                            updated="${'$'}MAC"
                        else
                            updated="${'$'}updated ${'$'}MAC"
                        fi
                    fi
                    if [ -n "${'$'}updated" ]; then
                        uci set "${'$'}sec.src_mac=${'$'}updated"
                    else
                        uci -q delete "${'$'}sec.src_mac"
                    fi
                done
                uci commit firewall
                /etc/init.d/firewall reload >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || true
            """.trimIndent()

            execCommand(config, cmd)
        }

    private fun extractBetween(text: String, startMarker: String, endMarker: String): String {
        val startIdx = text.indexOf(startMarker)
        if (startIdx == -1) return ""
        val afterStart = text.substring(startIdx + startMarker.length)
        val endIdx = afterStart.indexOf(endMarker)
        return if (endIdx == -1) afterStart else afterStart.substring(0, endIdx)
    }

    private fun isValidMac(mac: String): Boolean =
        Regex("^([0-9A-F]{2}:){5}[0-9A-F]{2}$").matches(mac.trim().uppercase())

    private fun parseSections(raw: String): Map<String, String> {
        val result = mutableMapOf<String, StringBuilder>()
        var currentKey: String? = null
        for (line in raw.lines()) {
            if (line.startsWith("===") && line.endsWith("===") && line.length > 6) {
                currentKey = line.removeSurrounding("===")
                result[currentKey] = StringBuilder()
            } else if (currentKey != null) {
                result[currentKey]?.appendLine(line)
            }
        }
        return result.mapValues { it.value.toString() }
    }
}
