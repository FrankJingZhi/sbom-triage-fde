/** SSE 流解析工具：fetch POST + ReadableStream + TextDecoder({ stream: true })。
 *
 * 严格按空行（\n\n）切帧，处理 chunk 粘包/半包：
 * - 不足一帧的尾部留在 buffer，等待下一个 chunk；
 * - 一个 chunk 含多帧时逐帧派发；
 * - 兼容 \r\n 行尾与多行 data:（按 SSE 规范用 \n 拼接）。
 */

export interface SSEFrame {
  event: string;
  data: string;
}

/** 从 buffer 中切出所有完整帧，返回剩余半包。 */
export function parseSSEFrames(buffer: string): { frames: SSEFrame[]; rest: string } {
  const normalized = buffer.replace(/\r\n/g, '\n');
  const frames: SSEFrame[] = [];
  let rest = normalized;
  let sep = rest.indexOf('\n\n');
  while (sep !== -1) {
    const rawFrame = rest.slice(0, sep);
    rest = rest.slice(sep + 2);
    let event = 'message';
    const dataLines: string[] = [];
    for (const line of rawFrame.split('\n')) {
      if (line.startsWith(':')) continue; // 注释/心跳
      const colon = line.indexOf(':');
      const field = colon === -1 ? line : line.slice(0, colon);
      let value = colon === -1 ? '' : line.slice(colon + 1);
      if (value.startsWith(' ')) value = value.slice(1);
      if (field === 'event') event = value;
      else if (field === 'data') dataLines.push(value);
    }
    if (dataLines.length > 0) frames.push({ event, data: dataLines.join('\n') });
    sep = rest.indexOf('\n\n');
  }
  return { frames, rest };
}

/** 消费响应体中的 SSE 流，逐帧回调；流结束时 flush 解码器与残留帧。 */
export async function consumeSSEStream(
  response: Response,
  onFrame: (frame: SSEFrame) => void,
): Promise<void> {
  if (!response.body) throw new Error('响应缺少 ReadableStream，无法消费 SSE');
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8');
  let buffer = '';
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const { frames, rest } = parseSSEFrames(buffer);
    buffer = rest;
    for (const frame of frames) onFrame(frame);
  }
  buffer += decoder.decode();
  // 末尾若无空行结尾，补一个分隔符以派发最后一帧
  const { frames } = parseSSEFrames(buffer + '\n\n');
  for (const frame of frames) onFrame(frame);
}
