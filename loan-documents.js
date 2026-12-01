const MAX_LOAN_DOCUMENT_BYTES = 1500000;
const MAX_LOAN_DOCUMENTS = 4;

function decodeLoanDocument(document) {
  const supportedTypes = ['application/pdf', 'image/jpeg', 'image/png'];
  const base64Pattern = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
  if (!document || !supportedTypes.includes(document.mimeType) || typeof document.data !== 'string') return null;
  if (!document.data || document.data.length > 2000000 || document.data.length % 4 !== 0 || !base64Pattern.test(document.data)) return null;
  const bytes = Buffer.from(document.data, 'base64');
  if (!bytes.length || bytes.length > MAX_LOAN_DOCUMENT_BYTES || bytes.toString('base64') !== document.data) return null;

  const isPng = document.mimeType === 'image/png'
    && bytes.length >= 8
    && bytes.subarray(0, 8).equals(Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]));
  const isJpeg = document.mimeType === 'image/jpeg'
    && bytes.length >= 3
    && bytes[0] === 255
    && bytes[1] === 216
    && bytes[2] === 255;
  const isPdf = document.mimeType === 'application/pdf'
    && bytes.length >= 5
    && bytes.subarray(0, 5).toString('ascii') === '%PDF-';
  if (!isPng && !isJpeg && !isPdf) return null;

  return {
    bytes,
    extension: isPng ? 'png' : isJpeg ? 'jpg' : 'pdf',
    mimeType: document.mimeType,
  };
}

module.exports = { MAX_LOAN_DOCUMENT_BYTES, MAX_LOAN_DOCUMENTS, decodeLoanDocument };
