import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs/promises';
import path from 'node:path';
import readline from 'node:readline/promises';
import { stdin, stdout } from 'node:process';

export const IPCD_PORT = 5001;
export const DEFAULT_USERNAME = 'admin';
const IPCD_MAGIC = 0xe12b83c7;
const PWD_KEY = 'RDpbLfCPsJZ7fiv';
const PWD_DICT =
	'yLwVl0zKqws7LgKPRQ84Mdt708T1qQ3Ha7xv3H7NyU84p21BriUWBU43odz3iP4rBL3cD02KZciXTysVXiV8ngg6vL48rPJyAUw0HurW20xqxv9aYb4M9wK1Ae0wlro510qXeU07kV57fQMc8L6aLgMLwygtc0F10a0Dg70TOoouyFhdysuRMO51yY5ZlOZZLEal1h0t9YQW0Ko7oBwmCAHoic4HYbUyVeU3sfQ1xtXcPcf1aT303wAQhv66qzW';
const AUTH_FILE_NAME = '.tpauth';

export interface WakeResult {
	ok: boolean;
	elapsedSec: string;
	ackState: number | null;
}

export interface DsResponse {
	error_code: number;
	[key: string]: any;
}

export interface SessionError extends Error {
	locked?: boolean;
	secLeft?: number;
	expired?: boolean;
}

interface IpcdMe {
	type: number;
	val: string | Buffer;
}

// 非 TTY 场景下共享单次管道读取，避免多个 readline 实例互相吞掉后续行
let pipedLinesPromise: Promise<string[]> | null = null;
let pipedLineIndex = 0;

function readNextPipedLine(): Promise<string> {
	if (!pipedLinesPromise) {
		pipedLinesPromise = new Promise<string[]>((resolve, reject) => {
			let data = '';
			stdin.setEncoding('utf8');
			stdin.on('data', (chunk: string) => {
				data += chunk;
			});
			stdin.on('end', () => {
				resolve(data.replace(/\r\n/g, '\n').split('\n'));
			});
			stdin.on('error', reject);
			stdin.resume();
		});
	}
	return pipedLinesPromise.then((lines) => lines[pipedLineIndex++] ?? '');
}

export async function promptLine(question: string): Promise<string> {
	if (!stdin.isTTY) {
		stdout.write(question);
		const line = await readNextPipedLine();
		stdout.write('\n');
		return line.trim();
	}
	const rl = readline.createInterface({ input: stdin, output: stdout });
	try {
		return (await rl.question(question)).trim();
	} finally {
		rl.close();
	}
}

export async function promptPassword(question: string): Promise<string> {
	if (!stdin.isTTY) {
		stdout.write(question);
		const line = await readNextPipedLine();
		stdout.write('\n');
		return line.replace(/[\r\n]+$/, '');
	}

	return new Promise<string>((resolve, reject) => {
		stdout.write(question);
		let buf = '';
		const wasRaw = stdin.isRaw;
		stdin.setRawMode(true);
		stdin.resume();

		const cleanup = (): void => {
			stdin.removeListener('data', onData);
			stdin.setRawMode(Boolean(wasRaw));
			stdin.pause();
		};

		const onData = (chunk: Buffer): void => {
			for (const ch of chunk.toString('utf8')) {
				if (ch === '\r' || ch === '\n') {
					cleanup();
					stdout.write('\n');
					resolve(buf);
					return;
				}
				if (ch === '\u0003') {
					cleanup();
					stdout.write('\n');
					reject(new Error('用户取消输入'));
					return;
				}
				if (ch === '\u007f' || ch === '\b') {
					if (buf.length > 0) {
						buf = buf.slice(0, -1);
						stdout.write('\b \b');
					}
					continue;
				}
				buf += ch;
				stdout.write('*');
			}
		};

		stdin.on('data', onData);
	});
}

export function getAuthFilePath(): string {
	return path.join(process.cwd(), AUTH_FILE_NAME);
}

export async function readSavedPassword(): Promise<string | null> {
	try {
		const raw = (await fs.readFile(getAuthFilePath(), 'utf8')).trim();
		if (!raw) return null;
		if (raw.startsWith('{')) {
			const parsed = JSON.parse(raw) as { password?: unknown };
			return typeof parsed.password === 'string' && parsed.password ? parsed.password : null;
		}
		return raw;
	} catch {
		return null;
	}
}

export async function savePassword(password: string): Promise<string> {
	const filePath = getAuthFilePath();
	await fs.writeFile(filePath, `${password}\n`, { encoding: 'utf8', mode: 0o600 });
	await fs.chmod(filePath, 0o600).catch(() => {});
	return filePath;
}

export async function loadOrPromptPassword(forcePrompt = false): Promise<string> {
	if (!forcePrompt) {
		const saved = await readSavedPassword();
		if (saved) {
			console.log(`[认证] 已从当前目录 ${AUTH_FILE_NAME} 读取密码`);
			return saved;
		}
	}

	const password = await promptPassword('admin 密码: ');
	if (!password) {
		throw new Error('密码不能为空');
	}

	const answer = (await promptLine(`是否保存密码到当前目录 ${AUTH_FILE_NAME}？(y/N): `)).toLowerCase();
	if (answer === 'y' || answer === 'yes') {
		const savedPath = await savePassword(password);
		console.log(`[认证] 已保存密码至 ${savedPath}（请勿提交到版本库）`);
	}

	return password;
}

export function normalizeMac(mac: string): string {
	const hex = mac.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
	if (hex.length !== 12) return '';
	return hex.match(/.{2}/g)?.join('-') ?? '';
}

function ipcdChecksum(buf: Buffer): number {
	let sum = 0;
	let i = 0;
	for (; i + 1 < buf.length; i += 2) sum += buf.readUInt16LE(i);
	if (i < buf.length) sum += buf[i] << 8;
	while (sum >>> 16) sum = (sum & 0xffff) + (sum >>> 16);
	return ~sum & 0xffff;
}

export function buildIpcdPacket(pktType: number, seq: number, mes: IpcdMe[]): Buffer {
	const payload = Buffer.concat(
		mes.map(({ type, val }) => {
			const v = Buffer.isBuffer(val) ? val : Buffer.from(val, 'ascii');
			const hdr = Buffer.alloc(4);
			hdr.writeUInt16BE(type, 0);
			hdr.writeUInt16BE(v.length, 2);
			return Buffer.concat([hdr, v]);
		}),
	);
	const pkt = Buffer.alloc(14 + payload.length);
	pkt[0] = 1;
	pkt[1] = pktType;
	pkt[2] = 14;
	pkt[3] = 0;
	pkt.writeUInt32BE(IPCD_MAGIC, 4);
	pkt.writeUInt16LE(0, 8);
	pkt.writeUInt16BE(payload.length, 10);
	pkt.writeUInt16BE(seq & 0xffff, 12);
	payload.copy(pkt, 14);
	pkt.writeUInt16LE(ipcdChecksum(pkt), 8);
	return pkt;
}

export async function isHttpAlive(ip: string, timeoutMs = 1200): Promise<boolean> {
	try {
		const res = await fetch(`http://${ip}/`, { signal: AbortSignal.timeout(timeoutMs) });
		return res.status === 200;
	} catch {
		return false;
	}
}

export async function wakeDevice(ip: string, mac = '', waitSec = 10): Promise<WakeResult> {
	const mes: IpcdMe[] = [];
	const normMac = mac ? normalizeMac(mac) : '';
	if (normMac) mes.push({ type: 5, val: normMac });
	mes.push({ type: 44, val: Buffer.from([1]) });
	const pkt = buildIpcdPacket(6, Math.floor(Math.random() * 0xffff), mes);

	const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
	let ackState: number | null = null;
	sock.on('message', (msg, rinfo) => {
		if (rinfo.address === ip && msg.length >= 19 && msg[1] === 7) {
			ackState = msg[msg.length - 1];
		}
	});
	await new Promise<void>((res, rej) => sock.bind(0, '0.0.0.0', (err) => (err ? rej(err) : res())));

	const t0 = Date.now();
	for (let i = 0; i < 3; i++) {
		sock.send(pkt, IPCD_PORT, ip);
		await new Promise((r) => setTimeout(r, 250));
	}
	sock.close();

	const deadline = t0 + waitSec * 1000;
	while (Date.now() < deadline) {
		if (await isHttpAlive(ip, 800)) {
			return { ok: true, elapsedSec: ((Date.now() - t0) / 1000).toFixed(2), ackState };
		}
		await new Promise((r) => setTimeout(r, 300));
	}
	return { ok: false, elapsedSec: ((Date.now() - t0) / 1000).toFixed(2), ackState };
}

function orgAuthPwd(pwd: string): string {
	let out = '';
	const len = Math.max(pwd.length, PWD_KEY.length);
	for (let i = 0; i < len; i++) {
		const k = i < pwd.length ? pwd.charCodeAt(i) : 187;
		const l = i < PWD_KEY.length ? PWD_KEY.charCodeAt(i) : 187;
		out += PWD_DICT.charAt((k ^ l) % PWD_DICT.length);
	}
	return out;
}

export async function loginDevice(ip: string, rawPassword: string): Promise<string> {
	const pre = (await fetch(`http://${ip}/`, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ method: 'do', login: {} }),
		signal: AbortSignal.timeout(3000),
	}).then((r) => r.json())) as DsResponse;

	if (pre.error_code === -40404) {
		const secLeft = Number(pre.data?.sec_left) || 60;
		const err: SessionError = new Error(`设备登录已被锁定（-40404），请等待约 ${secLeft} 秒后重试`);
		err.locked = true;
		err.secLeft = secLeft;
		throw err;
	}
	if (!pre.data?.key || !pre.data?.nonce) {
		throw new Error(`获取登录挑战参数失败: ${JSON.stringify(pre)}`);
	}

	const keyB64 = decodeURIComponent(String(pre.data.key));
	const nonce = String(pre.data.nonce);
	const useRsa = Array.isArray(pre.data.encrypt_type) && pre.data.encrypt_type.includes('2');
	let password = orgAuthPwd(rawPassword);
	let encryptType = '1';

	if (useRsa) {
		const pem = `-----BEGIN PUBLIC KEY-----\n${keyB64.match(/.{1,64}/g)?.join('\n') ?? keyB64}\n-----END PUBLIC KEY-----`;
		password = crypto
			.publicEncrypt(
				{ key: pem, padding: crypto.constants.RSA_PKCS1_PADDING },
				Buffer.from(`${password}:${nonce}`, 'utf8'),
			)
			.toString('base64');
		encryptType = '2';
	}

	const resp = (await fetch(`http://${ip}/`, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({
			method: 'do',
			login: { username: DEFAULT_USERNAME, password, encrypt_type: encryptType },
		}),
		signal: AbortSignal.timeout(3000),
	}).then((r) => r.json())) as DsResponse;

	if (resp.error_code !== 0 || !resp.stok) {
		throw new Error(`登录失败: ${JSON.stringify(resp)}`);
	}
	return decodeURIComponent(String(resp.stok));
}

export async function dsCall(ip: string, stok: string, payload: Record<string, unknown>): Promise<DsResponse> {
	const res = await fetch(`http://${ip}/stok=${encodeURIComponent(stok)}/ds`, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify(payload),
		signal: AbortSignal.timeout(4000),
	});
	if (res.status === 401) {
		const err: SessionError = new Error('SESSION_EXPIRED');
		err.expired = true;
		throw err;
	}
	if (!res.ok) throw new Error(`HTTP ${res.status}`);
	return (await res.json()) as DsResponse;
}
