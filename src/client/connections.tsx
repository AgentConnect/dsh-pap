import { useSyncExternalStore } from 'react';
import type { PapSettingsController } from './controller.js';

/** User-only lifecycle controls; protocol permissions remain in shared settings. */
export function PapConnections({controller}:{controller:PapSettingsController}) {
  const view=useSyncExternalStore(controller.subscribe,controller.getSnapshot);
  const busy=view.loading||view.pending;
  return <section aria-label="PAP 连接">
    <h2>PAP 连接</h2>
    <p>断开后，Agent 无法自动重新连接。需要你在此页面重新连接。</p>
    <button disabled={busy} onClick={()=>void controller.refresh()}>刷新连接状态</button>
    {view.error&&<p role="alert">{view.error}</p>}
    {!view.status.sessions.length&&<p>暂无 PAP 连接。通过 Agent 访问服务后，可在此管理连接。</p>}
    {view.status.sessions.map(session=><div key={session.sessionRef}>
      <p>{view.status.companies.find(company=>company.companyRef===session.companyRef)?.name??'PAP 服务'} · {session.anonymous?'匿名连接 · ':''}{session.staleVersion?'协议版本已变更':session.connected?'已连接':'已断开'}</p>
      <button disabled={busy||!session.connected} onClick={()=>void controller.execute({action:'session/disconnect',sessionRef:session.sessionRef})}>断开连接</button>
      {!session.anonymous&&<button disabled={busy||session.connected&&!session.staleVersion||!session.companyRef} onClick={()=>{
        if(session.staleVersion)void controller.execute({action:'session/reconnect',sessionRef:session.sessionRef});
        else if(session.companyRef)void controller.execute({action:'session/connect',companyRef:session.companyRef,...(session.accountSlot?{accountSlot:session.accountSlot}:{})});
      }}>重新连接</button>}
    </div>)}
    {view.operations.map(operation=>{
      if (!operation.reauthorization || operation.blocked) return null;
      const {sessionRef,scopes,anonymousSessionRef}=operation.reauthorization;
      return <div key={operation.operationRef}>
        <p>{view.status.companies.find(company=>company.companyRef===operation.companyRef)?.name??'PAP 服务'} · {operation.method} {operation.path}{scopes.length?` · ${scopes.join('、')}`:''}</p>
        <p>连接或协议已变更，请重新允许该操作。</p>
        {anonymousSessionRef?<>
          <p>这个操作使用过匿名连接。继续将创建新的匿名身份。</p>
          <button disabled={busy} onClick={()=>void controller.execute({action:'operation/restart-anonymous',operationRef:operation.operationRef,previousSessionRef:anonymousSessionRef})}>新建匿名连接并重新允许 {operation.method} {operation.path}</button>
        </>:sessionRef?<button disabled={busy} onClick={()=>void controller.execute({action:'operation/enable',operationRef:operation.operationRef,sessionRef,scopes})}>重新允许 {operation.method} {operation.path}</button>:<p>请先重新连接该商家。</p>}
      </div>;
    })}
  </section>;
}
