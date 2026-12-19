'use strict';

const conflict=(code,message)=>Object.assign(new Error(message),{code,status:503});
const busy=()=>conflict('PKI_MAINTENANCE','Certificate restore maintenance is active or requires recovery.');

function createMaintenance({pending=()=>false,waitMs=30000}={}) {
    const active=new Set(), requests=new WeakMap();
    let exclusive=false;
    function durable() { try { return pending(); } catch { return true; } }
    const blocked=()=>exclusive || durable();
    function enter() {
        if (blocked()) return null;
        let finish;
        const done=new Promise(resolve=>{finish=resolve;});
        active.add(done);
        const leave=()=>{active.delete(done);finish();};
        leave.done=done;
        return leave;
    }
    function admit(req,res) {
        const leave=enter();
        if (!leave) return false;
        requests.set(res,leave.done);
        const end=res.end;
        // A socket close is not server-side completion: authentication, DB
        // transactions and Docker callbacks may still be running. A wedged
        // handler fails the bounded drain, never authorizes replacement.
        res.end=function(...args) {
            try { return end.apply(this,args); } finally { leave(); }
        };
        return true;
    }
    async function run(fn) {
        const finish=enter();
        if (!finish) return;
        try { return await fn(); } finally { finish(); }
    }
    function drainIfOpen(recovery=false) {
        if (exclusive || (!recovery && durable())) throw busy();
        exclusive=true;
        return ()=>{exclusive=false;};
    }
    async function drain(res,{recovery=false}={}) {
        const release=drainIfOpen(recovery);
        let timer;
        try {
            const own=res && requests.get(res);
            await Promise.race([
                Promise.all([...active].filter(task=>task!==own)),
                new Promise((_,reject)=>{timer=setTimeout(()=>reject(conflict('PKI_DRAIN_TIMEOUT','Existing API activity did not finish in time. No replacement was started.')),waitMs);})
            ]);
            return release;
        } catch (error) { release(); throw error; }
        finally { clearTimeout(timer); }
    }
    return {admit,enter,run,drain,drainIfOpen,blocked,durable,exclusive:()=>exclusive};
}
module.exports={createMaintenance};
