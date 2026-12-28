'use strict';
const {createConnection}=require('mysql2/promise');

(async()=>{
    const db=await createConnection({host:process.env.DB_HOST||'mariadb',user:process.env.DB_USER||'radius',
        password:process.env.DB_PASS||'',database:process.env.DB_NAME||'radius'});
    try {
        const [[ready]]=await db.query('SELECT id FROM deployment_env_state WHERE id=1');
        if (!ready) throw new Error('Deployment migration incomplete');
    } finally { await db.end(); }
    require('./server');
})().catch(()=>{
    console.error('[Startup] Cannot verify deployment migration readiness. Use the matching release updater for an existing database; check schema and connectivity.');
    process.exitCode=1;
});
