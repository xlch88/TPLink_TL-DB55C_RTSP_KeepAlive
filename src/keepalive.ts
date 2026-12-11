#!/usr/bin/env node
/**
 * TP-LINK TL-DB55C 免云端/免 App 局域网保活守护脚本（Node.js 原生 TypeScript，零第三方依赖）
 *
 * 用法：
 * 	node src/keepalive.ts [ip] [--mac XX-XX-XX-XX-XX-XX] [--interval 30] [--once] [--no-auth] [--reauth]
 *
 * 说明：
 * 	用户名固定为 admin，默认读取当前目录 .tpauth（不存在时交互输入密码并询问是否保存），
 * 	以维护防休眠热开关（upgrade.status=2）；若加 --no-auth 则仅做纯 UDP 5001 唤醒保活。
 */

import {
	dsCall,
	isHttpAlive,
	loadOrPromptPassword,
	loginDevice,
	normalizeMac,
	promptLine,
	wakeDevice,
	type SessionError,
} from './doorbell.ts';

interface KeepaliveArgs {
	ip: string;
	mac: string;
	interval: number;
	once: boolean;
	noAuth: boolean;
	reauth: boolean;
	help: boolean;
}

function log(msg: string): void {
	const ts = new Date().toLocaleTimeString('zh-CN', { hour12: false });
	console.log(`[${ts}] ${msg}`);
}

function parseArgs(argv: string[]): KeepaliveArgs {
	const args: KeepaliveArgs = {
		ip: '',
		mac: '',
		interval: 30,
		once: false,
		noAuth: false,
		reauth: false,
		help: false,
	};
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (a === '-h' || a === '--help') args.help = true;
		else if (a === '--once') args.once = true;
		else if (a === '--no-auth') args.noAuth = true;
		else if (a === '--reauth') args.reauth = true;
		else if ((a === '--ip' || a === '-i') && argv[i + 1]) args.ip = argv[++i];
		else if ((a === '--mac' || a === '-m') && argv[i + 1]) args.mac = argv[++i];
		else if ((a === '--interval' || a === '-t') && argv[i + 1]) {
			args.interval = Math.max(5, Number(argv[++i]) || 30);
		} else if (!a.startsWith('-') && !args.ip) args.ip = a;
	}
	return args;
}

async function main(): Promise<void> {
	const args = parseArgs(process.argv.slice(2));
	if (args.help) {
		console.log(`用法:
	node src/keepalive.ts [ip] [--mac XX-XX-XX-XX-XX-XX] [--interval 30] [--once] [--no-auth] [--reauth]

选项:
	--ip, -i        门铃局域网 IP（不填则交互输入）
	--mac, -m       门铃 MAC（可选，不填则使用单播通用唤醒）
	--interval, -t  巡检间隔秒数，默认 30，最小 5
	--once          单次检查/唤醒后退出（适合 cron / systemd timer）
	--no-auth       纯 UDP 5001 唤醒模式，不登录也不维护防休眠热开关
	--reauth        忽略当前目录 .tpauth，重新交互输入 admin 密码`);
		return;
	}

	const ip = args.ip || (await promptLine('门铃 IP: '));
	if (!ip) {
		console.error('错误: 必须提供门铃 IP');
		process.exit(1);
	}

	const password: string | null = args.noAuth ? null : await loadOrPromptPassword(args.reauth);
	const mac = args.mac ? normalizeMac(args.mac) : '';
	let stok = '';
	let lockUntil = 0;
	let running = true;

	process.on('SIGINT', () => {
		log('收到退出信号，停止保活');
		running = false;
	});
	process.on('SIGTERM', () => {
		running = false;
	});

	async function ensureHotKeepAlive(): Promise<void> {
		if (!password || Date.now() < lockUntil) return;
		try {
			if (!stok) stok = await loginDevice(ip, password);
			let st;
			try {
				st = await dsCall(ip, stok, { method: 'get', upgrade: { name: ['status'] } });
			} catch (err) {
				if (!(err as SessionError).expired) throw err;
				stok = await loginDevice(ip, password);
				st = await dsCall(ip, stok, { method: 'get', upgrade: { name: ['status'] } });
			}
			if (st.upgrade?.status?.status !== '2') {
				const res = await dsCall(ip, stok, {
					method: 'set',
					low_power: { power_mode: { user_mode: '4' } },
					rtsp: { main: { enabled: 'on' } },
					upgrade: { status: { status: '2' } },
				});
				log(`已补打防休眠热开关 (upgrade.status=2): ${res.error_code === 0 ? '成功' : JSON.stringify(res)}`);
			}
		} catch (err) {
			const e = err as SessionError;
			stok = '';
			if (e.locked) {
				lockUntil = Date.now() + ((e.secLeft ?? 60) + 10) * 1000;
				log(`[警告] ${e.message}，暂停登录补打直至解锁`);
			} else {
				log(`[警告] 热开关检查失败: ${e.message}`);
			}
		}
	}

	log(`保活守护已启动 -> 目标: ${ip} | MAC: ${mac || '单播通用'} | 间隔: ${args.interval}s | 热开关维护: ${password ? '开启' : '关闭'}`);

	let first = true;
	while (running) {
		const alive = await isHttpAlive(ip);
		if (alive) {
			if (first) log('门铃在线');
			await ensureHotKeepAlive();
		} else {
			stok = '';
			log('检测到门铃休眠/无响应，发送 UDP 5001 唤醒包...');
			const wake = await wakeDevice(ip, mac, 10);
			if (wake.ok) {
				log(`唤醒成功（耗时 ${wake.elapsedSec}s，ACK=${wake.ackState ?? '-'}）`);
				await ensureHotKeepAlive();
			} else {
				log(`唤醒超时（${wake.elapsedSec}s），下一轮继续重试`);
			}
		}
		first = false;
		if (args.once || !running) break;
		await new Promise((r) => setTimeout(r, args.interval * 1000));
	}
}

main().catch((err: Error) => {
	console.error('[致命错误]', err.message);
	process.exit(1);
});
