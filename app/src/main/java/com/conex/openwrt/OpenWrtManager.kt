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
            session.connect(6000)

            try {
                val channel = session.openChannel("exec") as ChannelExec
                channel.setCommand(command)
                val out = ByteArrayOutputStream()
                channel.outputStream = out
                channel.connect(5000)

                while (!channel.isClosed) {
                    Thread.sleep(40)
                }
                channel.disconnect()
                out.toString("UTF-8")
            } finally {
                session.disconnect()
            }
        }

    /**
     * Obtiene estado general + lista completa de clientes (conectados y bloqueados)
     */
    suspend fun fetchDashboardAndClients(config: RouterConfig): Pair<RouterStats, List<ClientDevice>> {
        val start = System.currentTimeMillis()
        val script = """
            echo "===UPTIME==="
            cat /proc/uptime
            echo "===LOAD==="
            cat /proc/loadavg
            echo "===MEM==="
            free | awk '/Mem:/ {printf "%d", $3/$2 * 100}'
            echo ""
            echo "===RULES==="
            uci show firewall | grep -E "\.name=|\.src_mac="
            echo "===LEASES==="
            cat /tmp/dhcp.leases 2>/dev/null
            echo "===ARP==="
            ip neigh show dev br-lan 2>/dev/null
        """.trimIndent()

        val raw = execCommand(config, script)
        val latency = System.currentTimeMillis() - start

        val sections = parseSections(raw)

        // Uptime
        val uptimeSec = sections["UPTIME"]?.trim()?.split(" ")?.firstOrNull()?.toDoubleOrNull()?.toLong() ?: 0L
        val days = uptimeSec / 86400
        val hours = (uptimeSec % 86400) / 3600
        val mins = (uptimeSec % 3600) / 60
        val uptimeStr = "${days}d %02d:%02d".format(hours, mins)

        // Load
        val loadParts = sections["LOAD"]?.trim()?.split(" ") ?: emptyList()
        val loadStr = if (loadParts.size >= 3) "${loadParts[0]} ${loadParts[1]} ${loadParts[2]}" else "--"

        // RAM
        val ramPct = sections["MEM"]?.trim()?.toIntOrNull() ?: 0

        // Parsear reglas UCI para encontrar "Bloquear por MAC" y "Bloquear DNS por MAC"
        val rulesLines = sections["RULES"]?.lines() ?: emptyList()
        val ruleNames = mutableMapOf<String, String>() // firewall.@rule[0] -> Bloquear por MAC
        val ruleMacs = mutableMapOf<String, MutableSet<String>>()

        for (line in rulesLines) {
            val trimmed = line.trim()
            if (trimmed.contains(".name=")) {
                val prefix = trimmed.substringBefore(".name=")
                val name = trimmed.substringAfter(".name=").trim('\'', '"')
                ruleNames[prefix] = name
            } else if (trimmed.contains(".src_mac=")) {
                val prefix = trimmed.substringBefore(".src_mac=")
                val rawMacs = trimmed.substringAfter(".src_mac=").trim('\'', '"')
                val set = ruleMacs.getOrPut(prefix) { mutableSetOf() }
                rawMacs.split(" ", "\t").filter { it.isNotBlank() }.forEach {
                    set.add(it.uppercase())
                }
            }
        }

        val macRuleKey = ruleNames.entries.find {
            it.value.equals("Bloquear por MAC", ignoreCase = true)
        }?.key

        val dnsRuleKey = ruleNames.entries.find {
            it.value.equals("Bloquear DNS por MAC", ignoreCase = true)
        }?.key

        val blockedMacs = mutableSetOf<String>().apply {
            macRuleKey?.let { addAll(ruleMacs[it] ?: emptySet()) }
            dnsRuleKey?.let { addAll(ruleMacs[it] ?: emptySet()) }
        }

        // Parsear DHCP leases: timestamp mac ip hostname clientid
        val devicesMap = linkedMapOf<String, ClientDevice>()
        sections["LEASES"]?.lines()?.forEach { line ->
            val p = line.trim().split(Regex("\\s+"))
            if (p.size >= 4) {
                val mac = p[1].uppercase()
                val ip = p[2]
                val host = if (p[3] == "*" || p[3].isBlank()) "Dispositivo desconocido" else p[3]
                devicesMap[mac] = ClientDevice(
                    mac = mac,
                    ip = ip,
                    hostname = host,
                    isOnline = false,
                    isBlocked = blockedMacs.contains(mac)
                )
            }
        }

        // Parsear ARP (clientes activos en br-lan)
        sections["ARP"]?.lines()?.forEach { line ->
            val p = line.trim().split(Regex("\\s+"))
            val macIdx = p.indexOf("lladdr")
            if (p.isNotEmpty() && macIdx != -1 && macIdx + 1 < p.size) {
                val ip = p[0]
                val mac = p[macIdx + 1].uppercase()
                val state = p.lastOrNull() ?: ""
                val active = state in listOf("REACHABLE", "DELAY", "STALE", "PROBE")
                val existing = devicesMap[mac]
                devicesMap[mac] = ClientDevice(
                    mac = mac,
                    ip = ip,
                    hostname = existing?.hostname ?: "Cliente LAN",
                    isOnline = active,
                    isBlocked = blockedMacs.contains(mac)
                )
            }
        }

        // Asegurar que las MACs bloqueadas aunque no tengan lease activo aparezcan en la lista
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
            ruleMacFound = macRuleKey != null,
            ruleDnsFound = dnsRuleKey != null
        )

        return stats to sortedList
    }

    /**
     * Agrega o elimina la MAC en 'Bloquear por MAC' y 'Bloquear DNS por MAC' y recarga firewall
     */
    suspend fun setMacBlocked(config: RouterConfig, mac: String, block: Boolean): Result<Unit> =
        runCatching {
            val cleanMac = mac.trim().uppercase()
            val uciAction = if (block) "add_list" else "del_list"

            // Script shell POSIX compatible con Ash/BusyBox de OpenWrt
            val cmd = """
                MAC="$cleanMac"
                for i in $(seq 0 60); do
                    NAME=$(uci -q get firewall.@rule[${'$'}i].name) || break
                    if [ "${'$'}NAME" = "Bloquear por MAC" ] || [ "${'$'}NAME" = "Bloquear DNS por MAC" ]; then
                        uci -q del_list firewall.@rule[${'$'}i].src_mac="${'$'}MAC"
                        if [ "$uciAction" = "add_list" ]; then
                            uci add_list firewall.@rule[${'$'}i].src_mac="${'$'}MAC"
                        fi
                    fi
                done
                uci commit firewall
                /etc/init.d/firewall reload
            """.trimIndent()

            execCommand(config, cmd)
        }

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
