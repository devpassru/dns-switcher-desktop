import {
  AlertCircle,
  AlertTriangle,
  ArrowDownCircle,
  Info,
  Loader2,
  RefreshCw,
  WifiOff,
} from "lucide-react";
import type { AppStateSnapshot, DnsSetupIssue } from "../types/dns";

interface StatusBannersProps {
  state: AppStateSnapshot;
  onSelectFastest: () => void;
  onInstallBridge: () => void;
  onRepairSetup: () => void;
  onOpenRelease: (url: string) => void;
  onOpenSettings: () => void;
}

function describeSetupIssue(issue: DnsSetupIssue): {
  title: string;
  subtitle: string;
  isVpn: boolean;
} {
  switch (issue.kind) {
    case "bridgeNotRunning":
      return {
        title: "DoH-мост не запущен",
        subtitle: "Служба 127.0.0.1:53 остановлена",
        isVpn: false,
      };
    case "bridgeOutdated":
      return {
        title: "Обновление DoH-моста",
        subtitle: "Требуется обновить службу",
        isVpn: false,
      };
    case "port53Hijacked":
      return {
        title: "Порт 53 перехвачен",
        subtitle: issue.details,
        isVpn: false,
      };
    case "systemDnsOverwritten":
      return {
        title: "Настройка DNS перехвачена",
        subtitle:
          issue.currentServers.length === 0
            ? "Настройки DNS сброшены на DHCP"
            : `Сторонний DNS: ${issue.currentServers.join(", ")}`,
        isVpn: false,
      };
    case "resolverHijacked":
      return {
        title: issue.isVpnActive
          ? "VPN перехватил наш DNS"
          : "DNS-резолвер перехвачен",
        subtitle:
          issue.activeServers.length === 0
            ? "Запросы уходят в обход 127.0.0.1"
            : `Запросы уходят на ${issue.activeServers.join(", ")}`,
        isVpn: issue.isVpnActive,
      };
  }
}

export function StatusBanners({
  state,
  onSelectFastest,
  onInstallBridge,
  onRepairSetup,
  onOpenRelease,
  onOpenSettings,
}: StatusBannersProps) {
  const activeHealth = state.selectedProviderId
    ? state.healthMap[state.selectedProviderId]
    : undefined;

  const issue = state.setupIssue;

  return (
    <div className="flex flex-col gap-1.5">
      {state.port53Conflict && (
        <div className="flex items-center gap-2 rounded-lg bg-amber-500/12 px-2.5 py-1.5 text-[11px] text-amber-700 dark:text-amber-300">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />
          <span className="line-clamp-2">{state.port53Conflict}</span>
        </div>
      )}

      {state.selectedProviderId && activeHealth?.status === "unreachable" && (
        <div className="flex items-center gap-2 rounded-lg bg-red-500/12 px-2.5 py-1.5">
          <AlertCircle className="h-3.5 w-3.5 shrink-0 text-red-500" />
          <div className="min-w-0 flex-1">
            <div className="text-[11px] font-semibold">
              Текущий сервер не отвечает
            </div>
            <div className="truncate text-[10px] text-gray-500 dark:text-gray-400">
              {activeHealth.reason}
            </div>
          </div>
          <button
            type="button"
            onClick={onSelectFastest}
            className="shrink-0 rounded bg-blue-500 px-2 py-0.5 text-[11px] font-medium text-white hover:bg-blue-600"
          >
            Сменить
          </button>
        </div>
      )}

      {issue ? (
        (() => {
          const info = describeSetupIssue(issue);
          const isOutdated = issue.kind === "bridgeOutdated";
          return (
            <div className="flex items-center gap-2 rounded-lg bg-amber-500/12 px-2.5 py-1.5">
              {isOutdated ? (
                <RefreshCw className="h-3.5 w-3.5 shrink-0 text-amber-500" />
              ) : info.isVpn ? (
                <WifiOff className="h-3.5 w-3.5 shrink-0 text-amber-500" />
              ) : (
                <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-500" />
              )}
              <div className="min-w-0 flex-1">
                <div className="text-[11px] font-semibold">{info.title}</div>
                <div className="truncate text-[10px] text-gray-500 dark:text-gray-400">
                  {info.subtitle}
                </div>
              </div>
              {state.isRepairingSetup ? (
                <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-amber-500" />
              ) : (
                <button
                  type="button"
                  onClick={isOutdated ? onInstallBridge : onRepairSetup}
                  className="shrink-0 rounded bg-blue-500 px-2 py-0.5 text-[11px] font-medium text-white hover:bg-blue-600"
                >
                  {isOutdated ? "Обновить" : "Исправить"}
                </button>
              )}
            </div>
          );
        })()
      ) : (
        state.isBridgeInstalled &&
        !state.isBridgeUpToDate && (
          <div className="flex items-center gap-2 rounded-lg bg-amber-500/12 px-2.5 py-1.5">
            <RefreshCw className="h-3.5 w-3.5 shrink-0 text-amber-500" />
            <div className="min-w-0 flex-1">
              <div className="text-[11px] font-semibold">Обновление DoH-моста</div>
              <div className="text-[10px] text-gray-500 dark:text-gray-400">
                Требуется обновить службу
              </div>
            </div>
            <button
              type="button"
              onClick={onInstallBridge}
              className="shrink-0 rounded bg-blue-500 px-2 py-0.5 text-[11px] font-medium text-white hover:bg-blue-600"
            >
              Обновить
            </button>
          </div>
        )
      )}

      {state.providers.length === 0 && (
        <div className="flex items-center gap-2 rounded-lg bg-blue-500/12 px-2.5 py-1.5">
          <Info className="h-3.5 w-3.5 shrink-0 text-blue-500" />
          <div className="min-w-0 flex-1">
            <div className="text-[11px] font-semibold">
              В системе нет DNS-серверов
            </div>
            <div className="text-[10px] text-gray-500 dark:text-gray-400">
              URL можно получить на rungate
            </div>
          </div>
          <button
            type="button"
            onClick={onOpenSettings}
            className="shrink-0 rounded bg-blue-500 px-2 py-0.5 text-[11px] font-medium text-white hover:bg-blue-600"
          >
            Добавить
          </button>
        </div>
      )}

      {state.updateStatus.status === "available" && (
        <div className="flex items-center gap-2 rounded-lg bg-blue-500/12 px-2.5 py-1.5">
          <ArrowDownCircle className="h-3.5 w-3.5 shrink-0 text-blue-500" />
          <div className="min-w-0 flex-1">
            <div className="text-[11px] font-semibold">
              Доступна версия v{state.updateStatus.version}
            </div>
            <div className="text-[10px] text-gray-500 dark:text-gray-400">
              Обновление на GitHub Releases
            </div>
          </div>
          <button
            type="button"
            onClick={() =>
              state.updateStatus.status === "available" &&
              onOpenRelease(state.updateStatus.releaseUrl)
            }
            className="shrink-0 rounded bg-blue-500 px-2 py-0.5 text-[11px] font-medium text-white hover:bg-blue-600"
          >
            Скачать
          </button>
        </div>
      )}
    </div>
  );
}
