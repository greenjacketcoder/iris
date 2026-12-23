import { Show, type JSX } from "solid-js";
import { appName } from "../lib/apps";
import { AppIcon } from "./AppIcon";
import { Icon } from "./Icon";

interface Props {
  // the app the row is about; its name leads the heading
  app: string | null;
  // what happened, beside the app's name, or the heading itself without an app
  label: string;
  // shown where the app's icon goes when there is no app
  icon: string;
  time: string;
  text?: string;
  block?: boolean;
  // unset for a log with nothing to read, which then has no dot column
  unread?: boolean;
  onClick?: () => void;
  // sits under the time, at the row's right edge
  aside?: JSX.Element;
  // the buttons under the text
  children?: JSX.Element;
}

// one row of the Alerts and History logs. every part keeps its own column, so
// rows of different kinds line up
export function AlertRow(props: Props) {
  return (
    <div class="row alert" classList={{ unread: props.unread, clickable: !!props.onClick }} onClick={() => props.onClick?.()}>
      <Show when={props.unread !== undefined}>
        <span class="unread-dot" />
      </Show>
      <Show when={props.app} fallback={<span class="app-ico"><Icon name={props.icon} size={13} /></span>}>
        {(path) => <AppIcon path={path()} />}
      </Show>
      <div class="alert-body">
        <div class="alert-head" classList={{ block: props.block }}>
          <Show when={props.app} fallback={<b>{props.label}</b>}>
            {(path) => (
              <>
                <b>{appName(path())}</b> <span class="alert-cat">{props.label}</span>
              </>
            )}
          </Show>
        </div>
        <Show when={props.text}>
          <div class="alert-text">{props.text}</div>
        </Show>
        {props.children}
      </div>
      <div class="alert-side">
        <span class="alert-time">{props.time}</span>
        {props.aside}
      </div>
    </div>
  );
}
