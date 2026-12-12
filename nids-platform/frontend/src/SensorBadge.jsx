import { usePolling } from './utils';
import { humanAge } from './format';

export default function SensorBadge({ showFull = false }) {
  const { data } = usePolling('/sensor', 5000);
  const online = !!(data && data.online);
  const color = online ? 'var(--accent)' : 'var(--text-2)';
  const ageText = data && data.seen ? humanAge(data.age) : '';

  const label = !data
    ? 'Sensor...'
    : online
      ? 'Sensor online'
      : 'Sensor offline';

  const shortLabel = !data ? 'Sensor...' : online ? 'Online' : 'Offline';

  const tip = data && data.seen
    ? `${data.host || 'sensor'} · last seen ${ageText} · ${(data.packets || 0).toLocaleString()} packets`
    : 'No heartbeat received yet';

  return (
    <span title={tip} className={'sensor-pill' + (showFull ? ' sensor-pill-full' : '')}>
      <span
        className={'sensor-dot' + (online ? ' online' : '')}
        style={{ background: data ? color : 'var(--muted)' }}
      />
      <span className="sensor-label-full">{label}</span>
      {!showFull && <span className="sensor-label-short">{shortLabel}</span>}
    </span>
  );
}
