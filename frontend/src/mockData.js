export const graphNodes = [];
export const graphEdges = [];
export const killChainStages = [
    { id: 1, name: 'Reconnaissance', technique: 'T1595', alerts: 0, active: false, icon: '📡' },
    { id: 2, name: 'Resource Development', technique: 'T1583', alerts: 0, active: false, icon: '🏗️' },
    { id: 3, name: 'Initial Access', technique: 'T1190', alerts: 0, active: false, icon: '🚪' },
    { id: 4, name: 'Execution', technique: 'T1059', alerts: 0, active: false, icon: '⚙️' },
    { id: 5, name: 'Persistence', technique: 'T1547', alerts: 0, active: false, icon: '📌' },
    { id: 6, name: 'Privilege Escalation', technique: 'T1068', alerts: 0, active: false, icon: '⬆️' },
    { id: 7, name: 'Defense Evasion', technique: 'T1027', alerts: 0, active: false, icon: '🌫️' },
    { id: 8, name: 'Credential Access', technique: 'T1110', alerts: 0, active: false, icon: '🔑' },
    { id: 9, name: 'Lateral Movement', technique: 'T1210', alerts: 0, active: false, icon: '↔️' }
];

export const agentActivity = [];

export const executiveMetrics = {
    securityScore: 100,
    incidentsToday: 0,
    mttr: '0m',
    threatsBlocked: 0,
    honeytokensActive: 0,
    riskTrend: [],
    incidents: []
};

export const attackerLocations = [];

export const threatIntelIOCs = [];

export const generateLiveEvent = () => null;

export const nlExamples = [
    'Show me all critical alerts from the last hour',
    'Who is the attacker at 45.33.22.11?',
    'Summarize today\'s threat profile',
];

export const nlQueryHistory = [];
