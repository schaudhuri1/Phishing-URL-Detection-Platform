export default function IocDetails({ scan }) {
  const ips = (scan.abuseIpdb && scan.abuseIpdb.allResolvedIps) || [];

  const items = [
    { k: 'Submitted URL', v: scan.url.original },
    { k: 'Normalized URL', v: scan.url.normalized },
    { k: 'Hostname', v: scan.url.hostname },
    { k: 'Registered Domain', v: scan.url.domain || 'n/a' },
    { k: 'Resolved IP(s)', v: ips.length ? ips.join(', ') : 'n/a' },
    { k: 'Protocol', v: scan.url.protocol.toUpperCase() },
    { k: 'Raw IP Host', v: scan.url.isIp ? 'Yes' : 'No' },
    { k: 'Scanned At', v: new Date(scan.createdAt).toLocaleString() },
  ];

  return (
    <div className="ioc-grid">
      {items.map((item) => (
        <div className="ioc-item" key={item.k}>
          <div className="k">{item.k}</div>
          <div className="v">{item.v}</div>
        </div>
      ))}
    </div>
  );
}
