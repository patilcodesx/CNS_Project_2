// WebSocket connection for real-time updates
let ws = null;
let reconnectAttempts = 0;
const maxReconnectAttempts = 5;

function connectWebSocket() {
    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws`;
    
    ws = new WebSocket(wsUrl);
    
    ws.onopen = function() {
        console.log('🔗 WebSocket connected');
        reconnectAttempts = 0;
        updateConnectionStatus('connected');
    };
    
    ws.onmessage = function(event) {
        try {
            const data = JSON.parse(event.data);
            handleRealtimeData(data);
        } catch (error) {
            console.error('Error parsing WebSocket message:', error);
        }
    };
    
    ws.onclose = function() {
        console.log('🔌 WebSocket disconnected');
        updateConnectionStatus('disconnected');
        
        // Attempt to reconnect
        if (reconnectAttempts < maxReconnectAttempts) {
            reconnectAttempts++;
            const delay = Math.min(1000 * reconnectAttempts, 10000); // Exponential backoff
            console.log(`Reconnecting in ${delay}ms... (attempt ${reconnectAttempts})`);
            setTimeout(connectWebSocket, delay);
        }
    };
    
    ws.onerror = function(error) {
        console.error('WebSocket error:', error);
        updateConnectionStatus('error');
    };
}

function updateConnectionStatus(status) {
    const statusElement = document.getElementById('systemStatus');
    if (!statusElement) return;
    
    switch(status) {
        case 'connected':
            statusElement.innerHTML = `
                <span class="live-indicator live-online"></span>
                <span class="inline-flex items-center px-3 py-1 rounded-full text-sm font-medium bg-green-100 text-green-800">
                    System Online
                </span>
            `;
            break;
        case 'disconnected':
            statusElement.innerHTML = `
                <span class="live-indicator live-danger"></span>
                <span class="inline-flex items-center px-3 py-1 rounded-full text-sm font-medium bg-red-100 text-red-800">
                    Connection Lost
                </span>
            `;
            break;
        case 'error':
            statusElement.innerHTML = `
                <span class="live-indicator live-warning"></span>
                <span class="inline-flex items-center px-3 py-1 rounded-full text-sm font-medium bg-yellow-100 text-yellow-800">
                    Connection Error
                </span>
            `;
            break;
    }
}

function handleRealtimeData(data) {
    // Global data handler - can be overridden by specific pages
    switch(data.type) {
        case 'system_metrics':
            updateSystemMetrics(data.data);
            break;
        case 'new_alert':
            showNewAlert(data.data);
            break;
        case 'threat_level':
            updateThreatLevel(data.data.level);
            break;
        default:
            // Let page-specific handlers process
            if (typeof window.handleRealtimeData === 'function') {
                window.handleRealtimeData(data);
            }
    }
}

function updateSystemMetrics(metrics) {
    // Update metric cards if they exist
    const elements = {
        'cpu_usage': 'cpuUsage',
        'memory_usage': 'memoryUsage', 
        'disk_usage': 'diskUsage',
        'active_processes': 'activeProcesses',
        'network_connections': 'networkConnections'
    };
    
    for (const [key, elementId] of Object.entries(elements)) {
        const element = document.getElementById(elementId);
        if (element && metrics[key] !== undefined) {
            element.textContent = metrics[key].toFixed(1) + (key.includes('usage') ? '%' : '');
        }
    }
}

function showNewAlert(alert) {
    // Show browser notification if permitted
    if ('Notification' in window && Notification.permission === 'granted') {
        new Notification('🚨 Security Alert', {
            body: alert.message,
            icon: '/static/images/alert-icon.png'
        });
    }
    
    // Play alert sound
    playAlertSound();
    
    // Update alert counter
    const alertBadge = document.getElementById('alertBadge');
    if (alertBadge) {
        const currentCount = parseInt(alertBadge.textContent) || 0;
        alertBadge.textContent = currentCount + 1;
        alertBadge.style.display = 'flex';
    }
}

function playAlertSound() {
    // Simple beep sound for alerts
    const audioContext = new (window.AudioContext || window.webkitAudioContext)();
    const oscillator = audioContext.createOscillator();
    const gainNode = audioContext.createGain();
    
    oscillator.connect(gainNode);
    gainNode.connect(audioContext.destination);
    
    oscillator.frequency.value = 800;
    oscillator.type = 'sine';
    
    gainNode.gain.setValueAtTime(0.3, audioContext.currentTime);
    gainNode.gain.exponentialRampToValueAtTime(0.01, audioContext.currentTime + 0.5);
    
    oscillator.start(audioContext.currentTime);
    oscillator.stop(audioContext.currentTime + 0.5);
}

function updateThreatLevel(level) {
    const threatElement = document.getElementById('threatLevel');
    if (threatElement) {
        threatElement.textContent = level;
        threatElement.className = `threat-${level.toLowerCase()} p-2 rounded font-bold`;
    }
}

// Request notification permission on page load
document.addEventListener('DOMContentLoaded', function() {
    if ('Notification' in window && Notification.permission === 'default') {
        Notification.requestPermission();
    }
    
    connectWebSocket();
    
    // Update current time every second
    setInterval(() => {
        const timeElement = document.getElementById('currentTime');
        if (timeElement) {
            timeElement.textContent = new Date().toLocaleTimeString();
        }
    }, 1000);
});
