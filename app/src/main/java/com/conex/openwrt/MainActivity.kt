package com.conex.openwrt

import android.content.Context
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.launch

// Paleta inspirada en tu captura CONEX
val BgDark = Color(0xFF0A0E0D)
val CardDark = Color(0xFF111715)
val BorderSubtle = Color(0xFF1F2B27)
val EmeraldAccent = Color(0xFF10B981)
val AmberBadge = Color(0xFFF59E0B)
val DangerRed = Color(0xFFEF4444)
val TextPrimary = Color(0xFFF1F5F9)
val TextMuted = Color(0xFF7D8F89)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    background = BgDark,
                    surface = CardDark,
                    primary = EmeraldAccent
                )
            ) {
                Surface(modifier = Modifier.fillMaxSize(), color = BgDark) {
                    ConexApp()
                }
            }
        }
    }
}

@Composable
fun ConexApp() {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("conex_prefs", Context.MODE_PRIVATE) }
    val manager = remember { OpenWrtManager() }
    val scope = rememberCoroutineScope()

    var config by remember {
        mutableStateOf(
            RouterConfig(
                host = prefs.getString("host", "192.168.1.1") ?: "192.168.1.1",
                port = prefs.getInt("port", 22),
                username = prefs.getString("user", "root") ?: "root",
                password = prefs.getString("pass", "") ?: ""
            )
        )
    }

    var showSettings by remember { mutableStateOf(config.password.isBlank()) }
    var showAddMacDialog by remember { mutableStateOf(false) }

    var stats by remember { mutableStateOf(RouterStats()) }
    var clients by remember { mutableStateOf<List<ClientDevice>>(emptyList()) }
    var searchQuery by remember { mutableStateOf("") }
    var isLoading by remember { mutableStateOf(false) }
    var busyMac by remember { mutableStateOf<String?>(null) }
    var statusBanner by remember { mutableStateOf<String?>(null) }

    fun refreshData() {
        if (config.password.isBlank()) {
            showSettings = true
            return
        }
        scope.launch {
            isLoading = true
            statusBanner = null
            try {
                val (newStats, newClients) = manager.fetchDashboardAndClients(config)
                stats = newStats
                clients = newClients
                if (!newStats.ruleMacFound || !newStats.ruleDnsFound) {
                    statusBanner = "Aviso: Verifica que existan 'Bloquear por MAC' y 'Bloquear DNS por MAC' en LuCI."
                }
            } catch (e: Exception) {
                statusBanner = "Error SSH: ${e.localizedMessage ?: "No se pudo conectar"}"
            } finally {
                isLoading = false
            }
        }
    }

    LaunchedEffect(Unit) {
        if (config.password.isNotBlank()) refreshData()
    }

    val filteredClients = remember(clients, searchQuery) {
        if (searchQuery.isBlank()) clients
        else clients.filter {
            it.hostname.contains(searchQuery, ignoreCase = true) ||
                it.mac.contains(searchQuery, ignoreCase = true) ||
                it.ip.contains(searchQuery, ignoreCase = true)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .statusBarsPadding()
            .padding(horizontal = 16.dp)
    ) {
        // TOP BAR estilo CONEX
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(
                    modifier = Modifier
                        .size(10.dp)
                        .clip(CircleShape)
                        .background(if (statusBanner?.startsWith("Error") == true) DangerRed else EmeraldAccent)
                )
                Spacer(Modifier.width(10.dp))
                Text(
                    text = "CONEX",
                    color = TextPrimary,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.5.sp
                )
            }

            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                // Badge de latencia
                Surface(
                    shape = RoundedCornerShape(50),
                    color = CardDark,
                    border = BorderStroke(1.dp, BorderSubtle)
                ) {
                    Text(
                        text = "${stats.latencyMs} ms",
                        color = TextPrimary,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 12.sp,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }

                // Badge reglas activas
                Surface(
                    shape = RoundedCornerShape(50),
                    color = AmberBadge.copy(alpha = 0.12f),
                    border = BorderStroke(1.dp, AmberBadge.copy(alpha = 0.4f))
                ) {
                    Text(
                        text = "MAC + DNS",
                        color = AmberBadge,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp)
                    )
                }

                IconButton(onClick = { refreshData() }, modifier = Modifier.size(34.dp)) {
                    Icon(Icons.Rounded.Refresh, contentDescription = "Actualizar", tint = EmeraldAccent)
                }

                IconButton(onClick = { showSettings = true }, modifier = Modifier.size(34.dp)) {
                    Icon(Icons.Rounded.Settings, contentDescription = "Configurar SSH", tint = TextMuted)
                }
            }
        }

        // Tarjetas de telemetría rápida
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            StatCard(
                title = "UPTIME",
                value = stats.uptime,
                modifier = Modifier.weight(1f)
            )
            StatCard(
                title = "BLOQUEADOS",
                value = "${clients.count { it.isBlocked }} / ${clients.size}",
                accent = if (clients.any { it.isBlocked }) DangerRed else EmeraldAccent,
                modifier = Modifier.weight(1f)
            )
            StatCard(
                title = "RAM",
                value = "${stats.ramPercent}%",
                modifier = Modifier.weight(0.75f)
            )
        }

        Spacer(Modifier.height(12.dp))

        // Buscador + Botón MAC Manual
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedTextField(
                value = searchQuery,
                onValueChange = { searchQuery = it },
                placeholder = { Text("Buscar nombre, IP o MAC...", color = TextMuted, fontSize = 13.sp) },
                leadingIcon = { Icon(Icons.Rounded.Search, contentDescription = null, tint = TextMuted) },
                singleLine = true,
                shape = RoundedCornerShape(14.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedContainerColor = CardDark,
                    unfocusedContainerColor = CardDark,
                    focusedBorderColor = EmeraldAccent,
                    unfocusedBorderColor = BorderSubtle,
                    focusedTextColor = TextPrimary,
                    unfocusedTextColor = TextPrimary
                ),
                modifier = Modifier.weight(1f)
            )

            FilledTonalIconButton(
                onClick = { showAddMacDialog = true },
                shape = RoundedCornerShape(14.dp),
                colors = IconButtonDefaults.filledTonalIconButtonColors(
                    containerColor = CardDark,
                    contentColor = EmeraldAccent
                ),
                modifier = Modifier
                    .size(54.dp)
                    .border(1.dp, BorderSubtle, RoundedCornerShape(14.dp))
            ) {
                Icon(Icons.Rounded.Add, contentDescription = "Bloquear MAC manual")
            }
        }

        if (statusBanner != null) {
            Spacer(Modifier.height(8.dp))
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = DangerRed.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, DangerRed.copy(alpha = 0.4f)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = statusBanner!!,
                    color = Color(0xFFFCA5A5),
                    fontSize = 12.sp,
                    modifier = Modifier.padding(10.dp)
                )
            }
        }

        Spacer(Modifier.height(10.dp))

        if (isLoading && clients.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                CircularProgressIndicator(color = EmeraldAccent)
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(bottom = 24.dp)
            ) {
                items(filteredClients, key = { it.mac }) { client ->
                    ClientCard(
                        client = client,
                        isBusy = busyMac == client.mac,
                        onToggleBlock = {
                            scope.launch {
                                busyMac = client.mac
                                val targetState = !client.isBlocked
                                val result = manager.setMacBlocked(config, client.mac, targetState)
                                result.onSuccess {
                                    // Actualización optimista instantánea + recarga real
                                    clients = clients.map {
                                        if (it.mac == client.mac) it.copy(isBlocked = targetState) else it
                                    }
                                    refreshData()
                                }.onFailure { err ->
                                    statusBanner = "Error aplicando regla: ${err.localizedMessage}"
                                }
                                busyMac = null
                            }
                        }
                    )
                }
            }
        }
    }

    // Diálogo Configuración SSH
    if (showSettings) {
        SshConfigDialog(
            initial = config,
            onDismiss = { if (config.password.isNotBlank()) showSettings = false },
            onSave = { newCfg ->
                config = newCfg
                prefs.edit()
                    .putString("host", newCfg.host)
                    .putInt("port", newCfg.port)
                    .putString("user", newCfg.username)
                    .putString("pass", newCfg.password)
                    .apply()
                showSettings = false
                refreshData()
            }
        )
    }

    // Diálogo Bloquear MAC Manual
    if (showAddMacDialog) {
        AddManualMacDialog(
            onDismiss = { showAddMacDialog = false },
            onConfirm = { manualMac ->
                showAddMacDialog = false
                scope.launch {
                    busyMac = manualMac
                    manager.setMacBlocked(config, manualMac, true).onSuccess {
                        refreshData()
                    }.onFailure {
                        statusBanner = "Error bloqueando MAC: ${it.localizedMessage}"
                    }
                    busyMac = null
                }
            }
        )
    }
}

@Composable
fun StatCard(
    title: String,
    value: String,
    modifier: Modifier = Modifier,
    accent: Color = TextPrimary
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = CardDark,
        border = BorderStroke(1.dp, BorderSubtle),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(12.dp)) {
            Text(
                text = title,
                color = TextMuted,
                fontSize = 10.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = 1.sp
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = value,
                color = accent,
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                fontFamily = FontFamily.Monospace
            )
        }
    }
}

@Composable
fun ClientCard(
    client: ClientDevice,
    isBusy: Boolean,
    onToggleBlock: () -> Unit
) {
    val borderColor = if (client.isBlocked) DangerRed.copy(alpha = 0.45f) else BorderSubtle

    Surface(
        shape = RoundedCornerShape(16.dp),
        color = CardDark,
        border = BorderStroke(1.dp, borderColor),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(
                        modifier = Modifier
                            .size(8.dp)
                            .clip(CircleShape)
                            .background(
                                when {
                                    client.isBlocked -> DangerRed
                                    client.isOnline -> EmeraldAccent
                                    else -> TextMuted
                                }
                            )
                    )
                    Spacer(Modifier.width(8.dp))
                    Text(
                        text = client.hostname,
                        color = TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 15.sp,
                        maxLines = 1
                    )
                }

                Spacer(Modifier.height(4.dp))

                Text(
                    text = "${client.ip}  •  ${client.mac}",
                    color = TextMuted,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp
                )
            }

            Spacer(Modifier.width(10.dp))

            Button(
                onClick = onToggleBlock,
                enabled = !isBusy,
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (client.isBlocked) EmeraldAccent.copy(alpha = 0.16f) else DangerRed.copy(alpha = 0.16f),
                    contentColor = if (client.isBlocked) EmeraldAccent else DangerRed
                ),
                border = BorderStroke(
                    1.dp,
                    if (client.isBlocked) EmeraldAccent.copy(alpha = 0.5f) else DangerRed.copy(alpha = 0.5f)
                ),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)
            ) {
                if (isBusy) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp,
                        color = if (client.isBlocked) EmeraldAccent else DangerRed
                    )
                } else {
                    Icon(
                        imageVector = if (client.isBlocked) Icons.Rounded.LockOpen else Icons.Rounded.Block,
                        contentDescription = null,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(Modifier.width(6.dp))
                    Text(
                        text = if (client.isBlocked) "Desbloquear" else "Bloquear",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
            }
        }
    }
}

@Composable
fun SshConfigDialog(
    initial: RouterConfig,
    onDismiss: () -> Unit,
    onSave: (RouterConfig) -> Unit
) {
    var host by remember { mutableStateOf(initial.host) }
    var port by remember { mutableStateOf(initial.port.toString()) }
    var user by remember { mutableStateOf(initial.username) }
    var pass by remember { mutableStateOf(initial.password) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = CardDark,
        title = { Text("Conexión SSH OpenWrt", color = TextPrimary) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it },
                    label = { Text("IP del Router") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = port,
                    onValueChange = { port = it },
                    label = { Text("Puerto SSH") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = user,
                    onValueChange = { user = it },
                    label = { Text("Usuario") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = pass,
                    onValueChange = { pass = it },
                    label = { Text("Contraseña root") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true
                )
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    onSave(
                        RouterConfig(
                            host = host.trim(),
                            port = port.toIntOrNull() ?: 22,
                            username = user.trim(),
                            password = pass
                        )
                    )
                },
                colors = ButtonDefaults.buttonColors(containerColor = EmeraldAccent, contentColor = BgDark)
            ) {
                Text("Conectar", fontWeight = FontWeight.Bold)
            }
        }
    )
}

@Composable
fun AddManualMacDialog(
    onDismiss: () -> Unit,
    onConfirm: (String) -> Unit
) {
    var macInput by remember { mutableStateOf("") }
    val isValid = Regex("^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$").matches(macInput.trim())

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = CardDark,
        title = { Text("Bloquear MAC manual", color = TextPrimary) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Se añadirá a 'Bloquear por MAC' y 'Bloquear DNS por MAC'.",
                    color = TextMuted,
                    fontSize = 12.sp
                )
                OutlinedTextField(
                    value = macInput,
                    onValueChange = { macInput = it.uppercase() },
                    placeholder = { Text("AA:BB:CC:DD:EE:FF") },
                    singleLine = true
                )
            }
        },
        confirmButton = {
            Button(
                enabled = isValid,
                onClick = { onConfirm(macInput.trim()) },
                colors = ButtonDefaults.buttonColors(containerColor = DangerRed, contentColor = TextPrimary)
            ) {
                Text("Bloquear", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancelar", color = TextMuted)
            }
        }
    )
}
