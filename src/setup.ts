#!/usr/bin/env node
/**
 * TP-LINK TL-DB55C 登录与防休眠改造脚本（Node.js 原生 TypeScript，零第三方依赖）
 *
 * 用法：
 * 	node src/setup.ts [ip] [--mac XX-XX-XX-XX-XX-XX] [--reauth] [--restore]
 *
 * 说明：
 * 	用户名固定为 admin，密码仅通过交互输入（或自动读取当前目录 .tpauth），不通过命令行参数传递。
 */

import net from 'node:net';
import {
	DEFAULT_USERNAME,
	dsCall,
	isHttpAlive,
	loadOrPromptPassword,
	loginDevice,
	normalizeMac,
	promptLine,
	wakeDevice,
} from './doorbell.ts';

interface SetupArgs {
	ip: string;
	mac: string;
	reauth: boolean;
	restore: boolean;
	help: boolean;
}

function parseArgs(argv: string[]): SetupArgs {
	const args: SetupArgs = { ip: '', mac: '', reauth: false, restore: false, help: false };
	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (a === '-h' || a === '--help') args.help = true;
		else if (a === '--restore') args.restore = true;
		else if (a === '--reauth') args.reauth = true;
		else if ((a === '--ip' || a === '-i') && argv[i + 1]) args.ip = argv[++i];
		else if ((a === '--mac' || a === '-m') && argv[i + 1]) args.mac = argv[++i];
		else if (!a.startsWith('-') && !args.ip) args.ip = a;
	}
	return args;
}

function probeRtsp(ip: string, streamPath: string, password: string): Promise<string> {
	return new Promise((resolve) => {
		const basic = Buffer.from(`${DEFAULT_USERNAME}:${password}`).toString('base64');
		const sock = net.connect({ host: ip, port: 554, timeout: 2000 }, () => {
			sock.write(
				`DESCRIBE rtsp://${ip}:554${streamPath} RTSP/1.0\r\nCSeq: 1\r\nAuthorization: Basic ${basic}\r\nAccept: application/sdp\r\n\r\n`,
			);
		});
		let data = '';
		sock.on('data', (chunk) => {
			data += chunk.toString('latin1');
			if (data.includes('\r\n\r\n')) {
				sock.destroy();
				resolve(data.split('\r\n')[0]);
			}
		});
		sock.on('error', (err: NodeJS.ErrnoException) => resolve(`ERROR(${err.code || err.message})`));
		sock.on('timeout', () => {
			sock.destroy();
			resolve('TIMEOUT');
		});
	});
}

async function main(): Promise<void> {
	const args = parseArgs(process.argv.slice(2));
	if (args.help) {
		console.log(`用法:
	node src/setup.ts [ip] [--mac XX-XX-XX-XX-XX-XX] [--reauth] [--restore]

选项:
	--ip, -i      门铃局域网 IP（不填则交互输入）
	--mac, -m     门铃 MAC（可选，不填则使用单播通用唤醒）
	--reauth      忽略当前目录 .tpauth，重新交互输入 admin 密码
	--restore     恢复正常休眠（关闭防休眠热开关）`);
		return;
	}

	const ip = args.ip || (await promptLine('门铃 IP: '));
	if (!ip) {
		console.error('错误: 必须提供门铃 IP');
		process.exit(1);
	}

	const password = await loadOrPromptPassword(args.reauth);
	const mac = args.mac ? normalizeMac(args.mac) : '';

	if (!(await isHttpAlive(ip))) {
		console.log(`[唤醒] ${ip} 当前处于休眠态，发送 UDP 5001 局域网唤醒包...`);
		const wake = await wakeDevice(ip, mac, 10);
		if (!wake.ok) {
			console.error('[失败] 唤醒超时，请确认门铃供电正常且处于实时预览模式（user_mode=4）');
			process.exit(1);
		}
		console.log(`[唤醒] 门铃已上线（耗时 ${wake.elapsedSec}s）`);
	}

	const stok = await loginDevice(ip, password);
	console.log('[登录] 认证成功');

	if (args.restore) {
		const res = await dsCall(ip, stok, {
			method: 'set',
			upgrade: { status: { status: '3' } },
		});
		console.log('[恢复] 已关闭防休眠热开关 (upgrade.status=3):', res.error_code === 0 ? '成功' : JSON.stringify(res));
		return;
	}

	// 1. 持久化配置：启用实时预览模式（休眠不断 Wi-Fi）并开启 RTSP
	const rMode = await dsCall(ip, stok, {
		method: 'set',
		low_power: { power_mode: { user_mode: '4' } },
		rtsp: { main: { enabled: 'on' } },
	});
	console.log('[改造 1/3] 实时预览模式 (user_mode=4) + RTSP 开启:', rMode.error_code === 0 ? '成功' : JSON.stringify(rMode));

	// 2. 拉满运行时 keep_alive_time（uint16 上限 65535 秒）
	const rTime = await dsCall(ip, stok, {
		method: 'set',
		lowpower_manager: {
			keep_alive_time: {
				base_factory: 65535,
				base_user_net_off: 65535,
				base_user_net_on: 65535,
				base_onboarding_connected: 65535,
				base_keep_alive_max: 65535,
				base_bind_success: 65535,
				base_bind_change: 65535,
				base_pir_wakeup: 65535,
				base_remote_wakeup: 65535,
				delay_ring: 65535,
				delay_pir: 65535,
				delay_repeater: 65535,
				delay_cstg: 65535,
				delay_buttoncall: 65535,
			},
		},
	});
	console.log('[改造 2/3] 拉满运行时 keep_alive_time (65535s):', rTime.error_code === 0 ? '成功' : JSON.stringify(rTime));

	// 3. 激活真正热生效且不受 180 秒视频流强清影响的防休眠槽位（slot[8], delay=0）
	const rKeep = await dsCall(ip, stok, {
		method: 'set',
		upgrade: { status: { status: '2' } },
	});
	console.log('[改造 3/3] 激活防休眠热开关 (upgrade.status=2, 免疫180s强清):', rKeep.error_code === 0 ? '成功' : JSON.stringify(rKeep));

	const verify = await dsCall(ip, stok, {
		method: 'get',
		low_power: { name: ['power_mode'] },
		rtsp: { name: ['main'] },
		upgrade: { name: ['status'] },
		factory_info: { name: ['info'] },
	});
	const realMac = mac || normalizeMac(String(verify.factory_info?.info?.mac ?? ''));
	const s1 = await probeRtsp(ip, '/stream1', password);
	const s2 = await probeRtsp(ip, '/stream2', password);

	console.log('\n=== 改造结果汇总 ===');
	console.log('设备 MAC       :', realMac || '未知');
	console.log('电源模式       :', verify.low_power?.power_mode?.user_mode, '(4=实时预览模式，持久化)');
	console.log('防休眠热开关   :', verify.upgrade?.status?.status, '(2=已开启，断电重启需重新执行或由 keepalive.ts 自动维护)');
	console.log('RTSP 开关      :', verify.rtsp?.main?.enabled);
	console.log('主码流 /stream1:', s1, `-> rtsp://${DEFAULT_USERNAME}:<密码>@${ip}:554/stream1`);
	console.log('子码流 /stream2:', s2, `-> rtsp://${DEFAULT_USERNAME}:<密码>@${ip}:554/stream2`);
}

main().catch((err: Error) => {
	console.error('[错误]', err.message);
	process.exit(1);
});
