import { AbilityConstant, UIAbility, Want, WantAgent, wantAgent } from '@kit.AbilityKit';
import { hilog } from '@kit.PerformanceAnalysisKit';
import { window } from '@kit.ArkUI';
import { backgroundTaskManager } from '@kit.BackgroundTasksKit';

const DOMAIN = 0xF000;
const TAG = 'fqrouter2';

/**
 * The VPN runs in a separate extension process that is started from this ability. Without a
 * continuous task the system freezes that process as soon as the start window closes
 * (`DOZE_BY_START_WINDOW_TIMEOUT`), which tears the tunnel down after roughly half a minute.
 * A data-transfer continuous task is the sanctioned way to keep it running.
 */
export default class EntryAbility extends UIAbility {
  private continuousTaskStarted: boolean = false;

  onCreate(want: Want, launchParam: AbilityConstant.LaunchParam): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onCreate');
  }

  onDestroy(): void {
    hilog.info(DOMAIN, TAG, 'EntryAbility onDestroy');
    this.stopContinuousTask();
  }

  onWindowStageCreate(windowStage: window.WindowStage): void {
    hilog.info(DOMAIN, TAG, 'onWindowStageCreate');
    windowStage.loadContent('pages/Index', (err) => {
      if (err.code) {
        hilog.error(DOMAIN, TAG, 'loadContent failed: %{public}s', JSON.stringify(err));
        return;
      }
      hilog.info(DOMAIN, TAG, 'loadContent done');
      this.startContinuousTask();
    });
  }

  onWindowStageDestroy(): void {
    hilog.info(DOMAIN, TAG, 'onWindowStageDestroy');
  }

  onForeground(): void {
    hilog.info(DOMAIN, TAG, 'onForeground');
  }

  onBackground(): void {
    hilog.info(DOMAIN, TAG, 'onBackground');
  }

  private async startContinuousTask(): Promise<void> {
    if (this.continuousTaskStarted) {
      return;
    }
    try {
      const info: wantAgent.WantAgentInfo = {
        wants: [
          {
            bundleName: this.context.abilityInfo.bundleName,
            abilityName: this.context.abilityInfo.name
          }
        ],
        actionType: wantAgent.OperationType.START_ABILITY,
        requestCode: 0,
        actionFlags: [wantAgent.WantAgentFlags.UPDATE_PRESENT_FLAG]
      };
      const agent: WantAgent = await wantAgent.getWantAgent(info);
      const modes: string[] = ['dataTransfer'];
      const notification = await backgroundTaskManager.startBackgroundRunning(this.context, modes, agent);
      this.continuousTaskStarted = true;
      hilog.info(DOMAIN, TAG, 'continuous task started notificationId=%{public}d', notification.notificationId);
    } catch (e) {
      const reason: string = e instanceof Error ? `${e.name}: ${e.message}` : JSON.stringify(e);
      hilog.error(DOMAIN, TAG, 'startBackgroundRunning failed: %{public}s', reason);
    }
  }

  private stopContinuousTask(): void {
    if (!this.continuousTaskStarted) {
      return;
    }
    this.continuousTaskStarted = false;
    backgroundTaskManager.stopBackgroundRunning(this.context)
      .then(() => {
        hilog.info(DOMAIN, TAG, 'continuous task stopped');
      })
      .catch((e: Object) => {
        const reason: string = e instanceof Error ? `${e.name}: ${e.message}` : JSON.stringify(e);
        hilog.error(DOMAIN, TAG, 'stopBackgroundRunning failed: %{public}s', reason);
      });
  }
}
