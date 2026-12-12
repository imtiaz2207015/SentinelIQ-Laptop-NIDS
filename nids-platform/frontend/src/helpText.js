export const SENSOR_OFFLINE_GUIDE = {
  title: 'How to Turn On Your Laptop Sensor',
  subtitle:
    'Your personal sensor key lives in Settings > Network Sensor. Follow these 3 simple steps to start live detection and Windows Firewall protection:',
  steps: [
    {
      num: 1,
      title: 'Copy Your Sensor Key',
      text: 'Open Settings > Network Sensor and copy (or regenerate) your personal SENSOR_KEY.',
    },
    {
      num: 2,
      title: 'Run Laptop Protection Script',
      text: 'Open PowerShell as Administrator inside MachineLearningCVE and run .\\start_laptop_nids.ps1 -SensorKey "<YOUR_KEY>".',
    },
    {
      num: 3,
      title: 'Wait 10 Seconds',
      text: 'Live packet detection and Windows Defender Firewall blocking start immediately and this dashboard turns green.',
    },
  ],
};
