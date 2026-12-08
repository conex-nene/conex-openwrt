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
            uci export firewall 2>/dev/null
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

        // Parsear 'uci export firewall' para detectar reglas y MACs bloqueadas con precisión
        val blockedMacs = mutableSetOf<String>()
        var ruleMacFound = false
        var ruleDnsFound = false

        var currentRuleName = ""
        var currentRuleMacs = mutableListOf<String>()

        fun flushRule() {
            if (currentRuleName.equals("Bloquear por MAC", ignoreCase = true)) {
                ruleMacFound = true
                blockedMacs.addAll(currentRuleMacs)
            } else if (currentRuleName.equals("Bloquear DNS por MAC", ignoreCase = true)) {
                ruleDnsFound = true
                blockedMacs.addAll(currentRuleMacs)
            }
            currentRuleName = ""
            currentRuleMacs = mutableListOf()
        }

        sections["RULES"]?.lines()?.forEach { rawLine ->
            val line = rawLine.trim()
            if (line.startsWith("config rule")) {
                flushRule()
            } else if (line.startsWith("option name ")) {
                currentRuleName = line.removePrefix("option name ").trim().trim('\'', '"')
            } else if (line.startsWith("list src_mac ")) {
                val macVal = line.removePrefix("list src_mac ").trim().trim('\'', '"').uppercase()
                if (macVal.isNotBlank()) currentRuleMacs.add(macVal)
            } else if (line.startsWith("option src_mac ")) {
                val macList = line.removePrefix("option src_mac ").trim().trim('\'', '"')
                macList.split(" ", "\t").filter { it.isNotBlank() }.forEach {
                    currentRuleMacs.add(it.uppercase())
                }
            }
        }
        flushRule()

        val devicesMap = linkedMapOf<String, ClientDevice>()

        // 1. Leases DHCP (/tmp/dhcp.leases): lease_time mac ip hostname client_id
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

        // 2. /proc/net/arp: IP address, HW type, Flags, HW address, Mask, Device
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

        // 3. ip neigh: <IP> dev <iface> lladdr <MAC> <STATE>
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

        // 4. MACs bloqueadas en firewall que no aparezcan en leases/ARP
        for (bMac in blockedMacs) {
            if (!devicesMap.containsKey(bMac) && isValidMac(bMac)) {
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
            val mode = if (block) "BLOCK" else "UNBLOCK"

            // Bucle POSIX puro con contador 'i=0; i=$((i+1))' (no requiere 'seq')
            val cmd = """
                MAC="$cleanMac"
                MODE="$mode"
                i=0
                while uci -q get firewall.@rule[${'$'}i] >/dev/null 2>&1; do
                    NAME=$(uci -q get firewall.@rule[${'$'}i].name)
                    if [ "${'$'}NAME" = "Bloquear por MAC" ] || [ "${'$'}NAME" = "Bloquear DNS por MAC" ]; then
                        uci -q del_list firewall.@rule[${'$'}i].src_mac="${'$'}MAC"
                        if [ "${'$'}MODE" = "BLOCK" ]; then
                            uci add_list firewall.@rule[${'$'}i].src_mac="${'$'}MAC"
                        fi
                    fi
                    i=$((i + 1))
                done
                uci commit firewall
                /etc/init.d/firewall reload >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || true
            """.trimIndent()

            execCommand(config, cmd)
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
