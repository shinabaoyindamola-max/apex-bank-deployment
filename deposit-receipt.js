const MAX_DEPOSIT_RECEIPT_BYTES = 1500000;

function decodeDepositReceipt(image) {
  const supportedTypes = ['image/jpeg', 'image/png'];
  const base64Pattern = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
  if (!image || !supportedTypes.includes(image.mimeType) || typeof image.data !== 'string') return null;
  if (!image.data || image.data.length > 2000000 || image.data.length % 4 !== 0 || !base64Pattern.test(image.data)) return null;
  const bytes = Buffer.from(image.data, 'base64');
  if (!bytes.length || bytes.length > MAX_DEPOSIT_RECEIPT_BYTES || bytes.toString('base64') !== image.data) return null;
  const isPng = image.mimeType === 'image/png'
    && bytes.length >= 8
    && bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  const isJpeg = image.mimeType === 'image/jpeg'
    && bytes.length >= 3
    && bytes[0] === 255
    && bytes[1] === 216
    && bytes[2] === 255;
  if (!isPng && !isJpeg) return null;
  return { bytes, extension: isPng ? 'png' : 'jpg', mimeType: image.mimeType };
}

module.exports = { MAX_DEPOSIT_RECEIPT_BYTES, decodeDepositReceipt };
