"""OpenFilm 135i v54: native Windows bridge to upstream of135i scan engine.
Native usbscan transport from v8. New sequence is specific to the captured scanner.
Supervised load, 3600 DPI single scan or bounded color or B&W strip sweep, normal eject and JPEG output. No automatic recovery.
First job supports cold start or a verified clean prior v54 session; --repeat supports consecutive strip jobs without a power cycle.
Offline recovery of a complete retained sweep; IR dust correction is opt-in.
V31: avoid Python list conversion of bulk data; add strip timing metrics.
Retains v30 warm-restart endpoint checks and receipt compatibility.
Single-frame color/B&W uses numbered JPEGs and fixed crop. B&W uses visible data only.
V54: packet 310 is a data read. Validate completion and length only.
No change to hardware acquisition, warm loading, or eject sequences.
V47: profile-specific park checks and guarded recovery after a refused 600 DPI eject.
V46: selectable dual profiles and scaled crops. Plain RGB for single 3600 DPI scans.
V45: live pitch windows for B&W, tight trailing margin and selected recovery.
V44: dual acquisition for B&W strips, visible-only processing.
V43: experimental single-pass 5/6 frame color scans, dual 3600 only.
V41: overlap GUI strip conversion with acquisition, verify again at completion.
V40: neutralize reference-capture terminology; no protocol or receipt changes.
"""
import ctypes as C
from ctypes import wintypes as W
import sys, uuid, traceback

DEVICE = r'USB\VID_07B3&PID_1436\1'
IMAGE_GUID = '6bdd1fc6-810f-11d0-bec7-08002be2092f'
IOCTL_SEND_USB_REQUEST = (0x8000 << 16) | (0x809 << 2)

IOCTL_GET_PIPE_CONFIGURATION = (0x8000 << 16) | (0x80A << 2)
IOCTL_GET_CHANNEL_ALIGN_RQST = (0x8000 << 16) | (0x805 << 2)

class PipeInfo(C.Structure):
    _fields_ = [('MaximumPacketSize', C.c_uint16), ('EndpointAddress', C.c_uint8),
                ('Interval', C.c_uint8), ('PipeType', C.c_uint32)]

class PipeConfiguration(C.Structure):
    _fields_ = [('NumberOfPipes', C.c_uint32), ('PipeInfo', PipeInfo * 8)]

class ChannelInfo(C.Structure):
    _fields_ = [('EventChannelSize', C.c_uint32), ('ReadAlignment', C.c_uint32),
                ('WriteAlignment', C.c_uint32)]

def inspect_pipes(ioctl, handle):
    conf = PipeConfiguration()
    returned = W.DWORD()
    assert C.sizeof(conf) == 68 and C.sizeof(PipeInfo) == 8
    if not ioctl(handle, IOCTL_GET_PIPE_CONFIGURATION, None, 0, C.byref(conf), C.sizeof(conf), C.byref(returned), None):
        raise C.WinError(C.get_last_error())
    count = conf.NumberOfPipes
    print('Pipe configuration: bytes returned:', returned.value, 'count:', count)
    if not 0 <= count <= 8 or not 4 + count * 8 <= returned.value <= C.sizeof(conf):
        raise RuntimeError('Unexpected pipe configuration size or count')
    names = {0:'Control', 1:'Isochronous', 2:'Bulk', 3:'Interrupt'}
    for i in range(count):
        p = conf.PipeInfo[i]
        print(f'  Index {i}: endpoint 0x{p.EndpointAddress:02X} {names.get(p.PipeType, str(p.PipeType))} '
              f'{"IN" if p.EndpointAddress & 0x80 else "OUT"}, max packet {p.MaximumPacketSize}, interval {p.Interval}')
    ch = ChannelInfo()
    returned = W.DWORD()
    if ioctl(handle, IOCTL_GET_CHANNEL_ALIGN_RQST, None, 0, C.byref(ch), C.sizeof(ch), C.byref(returned), None):
        print('Default handle channel alignment:', 'bytes returned:', returned.value,
              'event:', ch.EventChannelSize, 'read:', ch.ReadAlignment, 'write:', ch.WriteAlignment)
    else:
        print('Optional alignment query failed:', C.WinError(C.get_last_error()))
    if not any(p.PipeType == 2 and p.EndpointAddress & 0x80 for p in conf.PipeInfo[:count]):
        raise RuntimeError('No bulk IN endpoint reported')
    print('SUCCESS: bulk IN endpoint identified. No bulk transfer attempted.')

class GUID(C.Structure):
    _fields_ = [('Data1', C.c_uint32), ('Data2', C.c_uint16),
                ('Data3', C.c_uint16), ('Data4', C.c_ubyte * 8)]

class IO_BLOCK_EX(C.Structure):
    _fields_ = [('uOffset', C.c_uint32), ('uLength', C.c_uint32),
                ('pbyData', C.c_void_p), ('uIndex', C.c_uint32),
                ('bRequest', C.c_ubyte), ('bmRequestType', C.c_ubyte),
                ('fTransferDirectionIn', C.c_ubyte)]


import time
import array
import errno

IOCTL_WAIT_ON_DEVICE_EVENT = 0x80002008
IOCTL_SET_TIMEOUT = 0x8000202c

class USBSCAN_TIMEOUT(C.Structure):
    _fields_ = [('TimeoutRead', C.c_uint32), ('TimeoutWrite', C.c_uint32), ('TimeoutEvent', C.c_uint32)]

class OVERLAPPED(C.Structure):
    _fields_ = [('Internal', C.c_size_t), ('InternalHigh', C.c_size_t),
                ('Offset', W.DWORD), ('OffsetHigh', W.DWORD), ('hEvent', W.HANDLE)]

class OverlappedIO:
    """Each IOCTL owns a distinct event and drains completion after cancellation."""
    def __init__(self, kernel, ioctl):
        self.k, self.raw_ioctl = kernel, ioctl
        self.create = kernel.CreateEventW
        self.create.argtypes = [C.c_void_p, W.BOOL, W.BOOL, W.LPCWSTR]
        self.create.restype = W.HANDLE
        self.wait = kernel.WaitForSingleObject
        self.wait.argtypes = [W.HANDLE, W.DWORD]; self.wait.restype = W.DWORD
        self.result = kernel.GetOverlappedResult
        self.result.argtypes = [W.HANDLE, C.POINTER(OVERLAPPED), C.POINTER(W.DWORD), W.BOOL]
        self.result.restype = W.BOOL
        self.cancel = kernel.CancelIoEx
        self.cancel.argtypes = [W.HANDLE, C.POINTER(OVERLAPPED)]; self.cancel.restype = W.BOOL
        self.close = kernel.CloseHandle
        self.close.argtypes = [W.HANDLE]; self.close.restype = W.BOOL
        self.last_timeout = False

    def __call__(self, handle, code, inbuf, insize, outbuf, outsize, returned, reserved, *, timeout_ms=5000, submit=None):
        if reserved is not None:
            raise ValueError('Caller must not provide an OVERLAPPED')
        event = self.create(None, True, False, None)
        if not event: raise C.WinError(C.get_last_error())
        op = OVERLAPPED(); op.hEvent = event
        actual = W.DWORD()
        self.last_timeout = False
        pending = False
        try:
            ok = (self.raw_ioctl(handle, code, inbuf, insize, outbuf, outsize, None, C.byref(op))
                  if submit is None else submit(C.byref(op)))
            if not ok:
                err = C.get_last_error()
                if err != 997: # ERROR_IO_PENDING
                    C.cast(returned, C.POINTER(W.DWORD))[0] = 0
                    C.set_last_error(err)
                    return False
                pending = True
                status = self.wait(event, timeout_ms)
                if status == 258: # WAIT_TIMEOUT
                    # Mark only a cancellation initiated by this exact request.
                    if self.cancel(handle, C.byref(op)):
                        self.last_timeout = True
                    else:
                        err = C.get_last_error()
                        if err != 1168: # ERROR_NOT_FOUND: completion raced cancel
                            raise C.WinError(err)
                elif status != 0:
                    raise RuntimeError(f'Unexpected wait result: {status:#x}')
            # Even after cancellation the kernel may still own the buffers.
            ok = self.result(handle, C.byref(op), C.byref(actual), True)
            err = C.get_last_error() if not ok else 0
            pending = False
            C.cast(returned, C.POINTER(W.DWORD))[0] = actual.value
            if not ok and not (self.last_timeout and err == 995):
                self.last_timeout = False
            if ok:
                self.last_timeout = False
            C.set_last_error(err)
            return bool(ok)
        finally:
            if pending:
                self.cancel(handle, C.byref(op))
                self.result(handle, C.byref(op), C.byref(actual), True)
            # Closing an event may clobber last error; preserve it for caller.
            err = C.get_last_error()
            self.close(event)
            C.set_last_error(err)

class ConnectionUnavailable(RuntimeError):
    """There is no open handle. This is distinct from mechanical readiness."""

def cm_strings(sizefn,listfn,args,flag):
    for _ in range(4):
        count=W.ULONG()
        rc=sizefn(C.byref(count),*args,flag)
        if rc or count.value<=1:
            if rc:print('CM size result:',hex(rc),flush=True)
            return []
        buf=C.create_unicode_buffer(count.value)
        rc=listfn(*args,buf,count.value,flag)
        if not rc:return [s for s in buf[:].split('\0') if s]
        if rc!=0x1a:
            print('CM list result:',hex(rc),flush=True)
            break
    return []

class ScannerDiscovery:
    def __init__(self,cfg):
        self.guid=GUID.from_buffer_copy(uuid.UUID(IMAGE_GUID).bytes_le)
        def bind(name,*args):
            fn=getattr(cfg,'CM_'+name)
            fn.argtypes=list(args);fn.restype=W.ULONG
            return fn
        p=C.POINTER(W.ULONG)
        txt=C.POINTER(C.c_wchar)
        self.functions=[]
        for name,args in [('Get_Device_ID_List',[W.LPCWSTR]),
                          ('Get_Device_Interface_List',[C.POINTER(GUID),W.LPCWSTR])]:
            self.functions.append((bind(name+'_SizeW',p,*args,W.ULONG),
                bind(name+'W',*args,txt,W.ULONG,W.ULONG)))
        self.locate=bind('Locate_DevNodeW',p,W.LPCWSTR,W.ULONG)
        self.status=bind('Get_DevNode_Status',p,p,W.ULONG,W.ULONG)

    def interfaces(self,device,flags=0):
        return cm_strings(*self.functions[1],(C.byref(self.guid),device),flags)

    def instances(self):
        ids=cm_strings(*self.functions[0],(None,),0)
        return [d for d in ids if d.upper().rpartition(chr(92))[0]==DEVICE.rpartition(chr(92))[0]]

    def present(self,device):
        node=W.ULONG()
        rc=self.locate(C.byref(node),device,0)
        if rc:
            print('PnP instance unavailable:',device,hex(rc),flush=True)
            return False
        status,problem=W.ULONG(),W.ULONG()
        rc=self.status(C.byref(status),C.byref(problem),node.value,0)
        print('PnP:',device,'result',hex(rc),'status',hex(status.value),'problem',problem.value,flush=True)
        return True

    def service(self,device):
        import winreg
        enum=r'SYSTEM\CurrentControlSet\Enum'+chr(92)+device
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,enum) as key:
                return winreg.QueryValueEx(key,'Service')[0].lower()
        except OSError as exc:
            print('Driver lookup:',exc,flush=True)
            return ''

def matching_paths(discovery):
    # Normal fast path. The instance-specific interface query establishes identity.
    paths=discovery.interfaces(DEVICE)
    if paths and discovery.service(DEVICE)=='usbscan':
        return DEVICE,paths
    # Windows can retain old instance records. Query the live class, then
    # associate each path with an exact 135i instance via the scoped CM API.
    active={p.casefold() for p in discovery.interfaces(None)}
    ids=dict.fromkeys([DEVICE]+[d.upper() for d in discovery.instances()])
    live=[d for d in ids if discovery.present(d)]
    if len(live)>1:
        raise ConnectionUnavailable('Multiple 135i scanners detected. Connect just the scanner you want to use.')
    if not live:return None,[]
    device=live[0]
    service=discovery.service(device)
    print('Live scanner:',device,'driver:',service,flush=True)
    if service!='usbscan':return None,[]
    direct=discovery.interfaces(device)
    if direct:return device,direct
    # CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES. Try registered names only
    # for the current instance. A successful open is still mandatory.
    registered=discovery.interfaces(device,1)
    # Exact instance path previously returned by Windows in successful logs.
    # Never substitute a generic numbered USBSCAN port.
    if device==DEVICE:
        prior=r'\\?\USB#VID_07B3&PID_1436#1#{6bdd1fc6-810f-11d0-bec7-08002be2092f}'
        if not any(p.casefold()==prior.casefold() for p in registered):
            registered.append(prior)
    registered.sort(key=lambda p:p.casefold() not in active)
    return device,registered

def connect_scanner(discovery,opener,cancelled,notify,sleep=time.sleep):
    last=None
    for attempt in range(21):
        if cancelled():raise ConnectionUnavailable('Cancelled before scanner connection.')
        instance,paths=matching_paths(discovery)
        print(f'USB discovery {attempt+1}:',paths,flush=True)
        for path in dict.fromkeys(paths):
            if cancelled():raise ConnectionUnavailable('Cancelled before scanner connection.')
            handle,last=opener(path)
            if handle is not None:return handle,instance
            print('CreateFile failed, Windows error',last,flush=True)
        if attempt==20:break
        if attempt==0:notify('Waiting for Windows to connect the 135i. Keep the holder out.')
        sleep(.4)
    if last in (32,33,5):
        raise ConnectionUnavailable(f'Windows denied scanner access (error {last}). Close other scanning software and click Scan again.')
    if last is not None:
        raise ConnectionUnavailable(f'Windows could not open the 135i (error {last}). Check its USB connection and try again.')
    raise ConnectionUnavailable('Windows has no available 135i USB interface. Check the USB connection and Device Manager, then click Scan again.')

def open_native(overlapped=False,*,cancelled=lambda:False,notify=print):
    if sys.platform!='win32':raise RuntimeError('This diagnostic requires Windows.')
    k=C.WinDLL('kernel32',use_last_error=True)
    discovery=ScannerDiscovery(C.WinDLL('cfgmgr32',use_last_error=True))
    print('OpenFilm native USB transport v54 (upstream scan engine)',flush=True)
    openfn = k.CreateFileW
    openfn.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE]
    openfn.restype = W.HANDLE
    closefn = k.CloseHandle
    closefn.argtypes = [W.HANDLE]; closefn.restype = W.BOOL
    ioctl = k.DeviceIoControl
    ioctl.argtypes = [W.HANDLE, W.DWORD, C.c_void_p, W.DWORD, C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.c_void_p]
    ioctl.restype = W.BOOL
    invalid = C.c_void_p(-1).value
    def opener(path):
        handle=openfn(path,0xC0000000,0,None,3,0x40000000 if overlapped else 0,None)
        if handle is None or handle==invalid:return None,C.get_last_error()
        return handle,None
    handle,instance=connect_scanner(discovery,opener,cancelled,notify)
    try:
        transport=OverlappedIO(k,ioctl) if overlapped else ioctl
        transport.scanner_instance=instance
        print('Connected:',instance,flush=True)
        return handle,transport,closefn
    except BaseException:
        closefn(handle)
        raise

def control_completion_count(incoming, length, reported):
    """Normalize a successful IOCTL only; failed calls never reach here."""
    if incoming:
        if reported != length:
            raise RuntimeError(f'Short control IN: {reported}/{length}; no retry')
        return reported
    if reported not in (0, length):
        raise RuntimeError(f'Unexpected control OUT completion: {reported}/{length}; no retry')
    return length


class NativeDevice:
    """PyUSB-shaped transport; v21 retains the v12 state-gated sequence."""
    idVendor = 0x07b3
    idProduct = 0x1436
    bus = address = 0

    def __init__(self,*,cancelled=lambda:False,notify=print):
        self.handle, self.ioctl, self.closefn = open_native(overlapped=True,cancelled=cancelled,notify=notify)
        self.scanner_instance=self.ioctl.scanner_instance
        self.ready = False
        self.counts = dict(control_in=0, control_out=0, bulk_in=0, bulk_out=0, events=0)
        try:
            self.readfile = self.ioctl.k.ReadFile
            self.writefile = self.ioctl.k.WriteFile
            for fn in (self.readfile, self.writefile):
                fn.argtypes = [W.HANDLE, C.c_void_p, W.DWORD, C.POINTER(W.DWORD), C.POINTER(OVERLAPPED)]
                fn.restype = W.BOOL
        except BaseException:
            self.close()
            raise

    def close(self):
        if self.handle is not None:
            h, self.handle = self.handle, None
            print('Completed transport calls:', self.counts, flush=True)
            if not self.closefn(h):
                raise C.WinError(C.get_last_error())

    def is_kernel_driver_active(self, interface):
        # Windows owns the configuration. Do not detach its existing driver.
        raise NotImplementedError('usbscan kernel driver must remain attached')

    def set_configuration(self):
        # Called by upstream only AFTER strict start-state verification.
        # usbscan already configured the USB device at enumeration; validate
        # its active endpoint layout instead of issuing SET_CONFIGURATION.
        conf = PipeConfiguration(); returned = W.DWORD()
        if not self.ioctl(self.handle, IOCTL_GET_PIPE_CONFIGURATION, None, 0,
                          C.byref(conf), C.sizeof(conf), C.byref(returned), None):
            raise C.WinError(C.get_last_error())
        if conf.NumberOfPipes != 3 or returned.value != C.sizeof(conf):
            raise RuntimeError('Unexpected pipe inventory; refusing writes')
        actual = {(p.EndpointAddress, p.PipeType, p.MaximumPacketSize) for p in conf.PipeInfo[:3]}
        if actual != {(0x81,2,512),(0x02,2,512),(0x83,3,1)}:
            raise RuntimeError(f'Unexpected endpoints: {actual}; refusing writes')
        self.ready = True
        print('Native configuration validated; no USB reset or driver detach.', flush=True)

    @staticmethod
    def deadline(timeout, default=5000):
        n = default if timeout is None else int(timeout)
        if not 1 <= n <= 120000:
            raise ValueError(f'Unsupported timeout: {n} ms')
        return n

    def failure(self, context, error, returned):
        import usb.core
        # A deadline is not proof that a write failed to reach the hardware.
        # Upstream treats write exceptions as session failures; never retry.
        if self.ioctl.last_timeout and error == 995 and returned == 0:
            raise usb.core.USBTimeoutError(f'{context}: deadline elapsed', errno=errno.ETIMEDOUT)
        raise usb.core.USBError(f'{context}: Windows error {error}; returned={returned}')

    def ctrl_transfer(self, bmRequestType, bRequest, wValue=0, wIndex=0, data_or_wLength=None, timeout=None):
        # usbscan IOCTL supports device-recipient vendor requests only.
        if bmRequestType not in (0x40,0xC0):
            raise RuntimeError(f'Unsupported control request type: {bmRequestType:#x}')
        incoming = bmRequestType == 0xC0
        if incoming:
            if not isinstance(data_or_wLength,int) or not 1 <= data_or_wLength <= 65535:
                raise ValueError('Invalid control IN length')
            length = data_or_wLength; data = (C.c_ubyte * length)()
        else:
            if not self.ready: raise RuntimeError('Write before verified configuration')
            if isinstance(data_or_wLength,int): raise ValueError('Expected OUT payload')
            payload = bytes(data_or_wLength) if data_or_wLength is not None else b''
            length = len(payload)
            if length > 65535: raise ValueError('Invalid control OUT length')
            data = (C.c_ubyte * length).from_buffer_copy(payload) if length else None
        req = IO_BLOCK_EX(wValue, length, C.addressof(data) if length else None, wIndex,
                          bRequest, bmRequestType, int(incoming))
        returned = W.DWORD()
        context = f'control {"IN" if incoming else "OUT"} {bRequest:02x}/{wValue:04x}/{wIndex:04x} len={length}'
        if not incoming and self.counts['control_out'] < 5:
            print('Attempting', context, flush=True)
        ok = self.ioctl(self.handle, IOCTL_SEND_USB_REQUEST, C.byref(req), C.sizeof(req),
                        data, length, C.byref(returned), None, timeout_ms=self.deadline(timeout))
        if not ok: self.failure(context, C.get_last_error(), returned.value)
        # usbscan uses IO_BLOCK_EX.pbyData for the outbound payload.
        # IOCTL completion counts OUTPUT bytes, not USB bytes sent. v7 readback
        # proved that an OK/zero-output completion programmed all 32 registers.
        # For successful OUT calls normalize to PyUSB's payload-length contract.
        # This is not independent proof of delivery for every subsequent write.
        count = control_completion_count(incoming, length, returned.value)
        self.counts['control_in' if incoming else 'control_out'] += 1
        if not incoming and self.counts['control_out'] <= 5:
            print('Completed', context, 'IOCTL output bytes=', returned.value,
                  'normalized OUT length=', count, flush=True)
        return array.array('B', bytes(data)) if incoming else count

    def read(self, endpoint, size_or_buffer, timeout=None):
        if not isinstance(size_or_buffer,int) or not 1 <= size_or_buffer <= 16*1024*1024:
            raise ValueError('Unsupported read size/buffer')
        size = size_or_buffer; data = (C.c_ubyte * size)(); returned = W.DWORD()
        deadline = self.deadline(timeout, 1000 if endpoint == 0x83 else 60000)
        if endpoint == 0x83 and size == 1:
            ok = self.ioctl(self.handle, IOCTL_WAIT_ON_DEVICE_EVENT, None, 0, data, size,
                            C.byref(returned), None, timeout_ms=deadline)
            if not ok: self.failure('interrupt IN', C.get_last_error(), returned.value)
            if returned.value != 1: raise RuntimeError('Unexpected event length')
            self.counts['events'] += 1
        elif endpoint == 0x81 and self.ready:
            ok = self.ioctl(self.handle, 0, None, 0, data, size, C.byref(returned), None,
                            timeout_ms=deadline, submit=lambda op: self.readfile(self.handle,data,size,None,op))
            if not ok: self.failure('bulk IN', C.get_last_error(), returned.value)
            if not 0 < returned.value <= size: raise RuntimeError('Invalid bulk IN length')
            self.counts['bulk_in'] += 1
            if self.counts['bulk_in'] == 1: print('First bulk IN:', returned.value, 'bytes', flush=True)
        else: raise RuntimeError(f'Unsupported read endpoint: {endpoint:#x}')
        # Copy the exact returned bytes directly from the ctypes buffer.
        # No Python list of individual integers; return type stays array('B').
        return array.array('B', C.string_at(data, returned.value))

    def write(self, endpoint, data, timeout=None):
        if endpoint != 0x02 or not self.ready: raise RuntimeError('Bulk OUT not allowed')
        payload = bytes(data); size = len(payload)
        if not 1 <= size <= 16*1024*1024: raise ValueError('Unsupported bulk OUT length')
        buf = (C.c_ubyte * size).from_buffer_copy(payload); returned = W.DWORD()
        ok = self.ioctl(self.handle, 0, None, 0, None, 0, C.byref(returned), None,
                        timeout_ms=self.deadline(timeout), submit=lambda op: self.writefile(self.handle,buf,size,None,op))
        if not ok: self.failure('bulk OUT', C.get_last_error(), returned.value)
        if returned.value != size: raise RuntimeError(f'Short bulk OUT: {returned.value}/{size}')
        self.counts['bulk_out'] += 1
        if self.counts['bulk_out'] == 1: print('First bulk OUT:', returned.value, 'bytes', flush=True)
        return returned.value



# Capture source: frustrated.pcap SHA256 fa541667869ad5bd1a14d6caece84cee13509efecd6ae80739a252f480b944ca
# tuple: source packet index, direction, request, value, index, length, bytes, delay-before
STARTUP = (
    (20, 0x40, 0x04, 0x0083, 0x0000, 64, "0122027803200402054806180700080009000a480b6c0c000d00110012041308140115801601170c181419001a001b001c001d001e101f00200c2100221a2300", False),
    (23, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (26, 0x40, 0x04, 0x0083, 0x0000, 64, "241a2500260027002b202c122dc030ee3180321f338e348035fb36fc3721386039023a003b003c003d003e003f014f6352075309540b5501560357055a125b00", False),
    (28, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (30, 0x40, 0x04, 0x0083, 0x0000, 64, "5c005e1f5f07600061006320677f687f690170067109720873097400750076007700780079007a007b007c007d007e757f308000812282008301841885008600", False),
    (32, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (34, 0x40, 0x04, 0x0083, 0x0000, 40, "87009300940095009d08a009a400a520a600a700a800a900aa00ab30b800b938ba00bd00be00bf00", False),
    (36, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (38, 0x40, 0x04, 0x0183, 0x0000, 4, "14801580", False),
    (40, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (42, 0x40, 0x0c, 0x008c, 0x0010, 1, "0d", False),
    (44, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (46, 0x40, 0x0c, 0x008c, 0x0013, 1, "0d", False),
    (48, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (50, 0x40, 0x04, 0x0083, 0x0000, 2, "0b64", False),
    (52, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (54, 0x40, 0x04, 0x0083, 0x0000, 2, "130f", False),
    (56, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (58, 0x40, 0x04, 0x0083, 0x0000, 2, "0b6c", False),
    (60, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (62, 0x40, 0x0c, 0x008b, 0x0007, 1, "01", False),
    (64, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (66, 0x40, 0x04, 0x008b, 0x0009, 4, "00000000", False),
    (68, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (70, 0xc0, 0x04, 0x008a, 0x0010, 3, "c84013", False),
    (72, 0x40, 0x04, 0x008b, 0x000b, 4, "00000100", False),
    (74, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (76, 0xc0, 0x04, 0x008a, 0x000f, 64, "ffffffffffffffff0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (78, 0x40, 0x04, 0x008b, 0x000b, 4, "40000100", False),
    (80, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (82, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (84, 0x40, 0x04, 0x008b, 0x000b, 4, "80000100", False),
    (86, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (88, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (90, 0x40, 0x04, 0x008b, 0x000b, 4, "c0000100", False),
    (92, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (94, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (96, 0x40, 0x04, 0x008b, 0x000b, 4, "00010100", False),
    (98, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (100, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (102, 0x40, 0x04, 0x008b, 0x000b, 4, "40010100", False),
    (104, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (106, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (108, 0x40, 0x04, 0x008b, 0x000b, 4, "80010100", False),
    (110, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (112, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (114, 0x40, 0x04, 0x008b, 0x000b, 4, "c0010100", False),
    (116, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (118, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (120, 0x40, 0x04, 0x008b, 0x000b, 4, "00020100", False),
    (122, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (124, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (126, 0x40, 0x04, 0x008b, 0x000b, 4, "40020100", False),
    (128, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (130, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (132, 0x40, 0x04, 0x008b, 0x000b, 4, "80020100", False),
    (134, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (136, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (138, 0x40, 0x04, 0x008b, 0x000b, 4, "c0020100", False),
    (140, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (142, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (144, 0x40, 0x04, 0x008b, 0x000b, 4, "00030100", False),
    (146, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (148, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (150, 0x40, 0x04, 0x008b, 0x000b, 4, "40030100", False),
    (152, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (154, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (156, 0x40, 0x04, 0x008b, 0x000b, 4, "80030100", False),
    (158, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (160, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (162, 0x40, 0x04, 0x008b, 0x000b, 4, "c0030100", False),
    (164, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (166, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (168, 0x40, 0x04, 0x008b, 0x000b, 4, "00040100", False),
    (170, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (172, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (174, 0x40, 0x04, 0x008b, 0x000b, 4, "40040100", False),
    (176, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (178, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (180, 0x40, 0x04, 0x008b, 0x000b, 4, "80040100", False),
    (182, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (184, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (186, 0x40, 0x04, 0x008b, 0x000b, 4, "c0040100", False),
    (188, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (190, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (192, 0x40, 0x04, 0x008b, 0x000b, 4, "00050100", False),
    (194, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (196, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (198, 0x40, 0x04, 0x008b, 0x000b, 4, "40050100", False),
    (200, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (202, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (204, 0x40, 0x04, 0x008b, 0x000b, 4, "80050100", False),
    (206, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (208, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (210, 0x40, 0x04, 0x008b, 0x000b, 4, "c0050100", False),
    (212, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (214, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (216, 0x40, 0x04, 0x008b, 0x000b, 4, "00060100", False),
    (218, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (220, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (222, 0x40, 0x04, 0x008b, 0x000b, 4, "40060100", False),
    (224, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (226, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (228, 0x40, 0x04, 0x008b, 0x000b, 4, "80060100", False),
    (230, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (232, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (234, 0x40, 0x04, 0x008b, 0x000b, 4, "c0060100", False),
    (236, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (238, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (240, 0x40, 0x04, 0x008b, 0x000b, 4, "00070100", False),
    (242, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (244, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (246, 0x40, 0x04, 0x008b, 0x000b, 4, "40070100", False),
    (248, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (250, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (252, 0x40, 0x04, 0x008b, 0x000b, 4, "80070100", False),
    (254, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (256, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (258, 0x40, 0x04, 0x008b, 0x000b, 4, "c0070100", False),
    (260, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (262, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (264, 0x40, 0x04, 0x008b, 0x000b, 4, "00080100", False),
    (266, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (268, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (270, 0x40, 0x04, 0x008b, 0x000b, 4, "40080100", False),
    (272, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (274, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (276, 0x40, 0x04, 0x008b, 0x000b, 4, "80080100", False),
    (278, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (280, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (282, 0x40, 0x04, 0x008b, 0x000b, 4, "c0080100", False),
    (284, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (286, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (288, 0x40, 0x04, 0x008b, 0x000b, 4, "00090100", False),
    (290, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (292, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (294, 0x40, 0x04, 0x008b, 0x000b, 4, "40090100", False),
    (296, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (298, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (300, 0x40, 0x04, 0x008b, 0x000b, 4, "80090100", False),
    (302, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (304, 0xc0, 0x04, 0x008a, 0x000f, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000", False),
    (306, 0x40, 0x04, 0x008b, 0x000b, 4, "c0090100", False),
    (308, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (310, 0xc0, 0x04, 0x008a, 0x000f, 64, "000000000000000000000000000000000000000000000000000000000000000000000000feffffffffffffffffffffffffffffffffffffffffffffffffffffff", False),
    (312, 0xc0, 0x04, 0x018e, 0x0122, 2, "d055", False),
    (314, 0xc0, 0x04, 0x018e, 0x0122, 2, "d055", False),
    (316, 0x40, 0x04, 0x0083, 0x0000, 2, "0310", False),
    (318, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (320, 0x40, 0x04, 0x0083, 0x0000, 2, "0300", False),
    (322, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (324, 0x40, 0x04, 0x0083, 0x0000, 6, "51005d005ef8", False),
    (326, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (328, 0x40, 0x04, 0x0083, 0x0000, 6, "51015d005e80", False),
    (330, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (332, 0x40, 0x04, 0x0083, 0x0000, 6, "51025d005e00", False),
    (334, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (336, 0x40, 0x04, 0x0083, 0x0000, 6, "51035d005e00", False),
    (338, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (340, 0x40, 0x04, 0x0083, 0x0000, 6, "51045d005e00", False),
    (342, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (344, 0x40, 0x04, 0x0083, 0x0000, 6, "51055d005e00", False),
    (346, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (348, 0x40, 0x04, 0x0083, 0x0000, 6, "51065d005e00", False),
    (350, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (352, 0x40, 0x04, 0x0083, 0x0000, 6, "51075d005e00", False),
    (354, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (356, 0xc0, 0x04, 0x018e, 0x0122, 2, "d055", False),
    (358, 0xc0, 0x04, 0x008e, 0x0122, 2, "2255", False),
    (870, 0xc0, 0x04, 0x018e, 0x0122, 2, "d055", False),
    (934, 0xc0, 0x0c, 0x008e, 0x0000, 1, "00", False),
    (936, 0xc0, 0x04, 0x008e, 0x3122, 2, "fe55", False),
    (938, 0x40, 0x04, 0x0083, 0x0000, 2, "317e", False),
    (940, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (942, 0xc0, 0x04, 0x008e, 0x3122, 2, "7e55", True),
    (944, 0x40, 0x04, 0x0083, 0x0000, 2, "31fe", False),
    (946, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (948, 0xc0, 0x04, 0x008e, 0x3222, 2, "0355", False),
    (950, 0x40, 0x04, 0x0083, 0x0000, 2, "3201", False),
    (952, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (954, 0xc0, 0x04, 0x018e, 0x0122, 2, "d855", False),
    (956, 0x40, 0x04, 0x0083, 0x0000, 2, "36fc", False),
    (958, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (960, 0x40, 0x04, 0x0083, 0x0000, 2, "338e", False),
    (962, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (964, 0xc0, 0x04, 0x008e, 0x3222, 2, "0555", False),
    (966, 0x40, 0x04, 0x0083, 0x0000, 2, "3207", False),
    (968, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
    (970, 0xc0, 0x04, 0x018e, 0x0122, 2, "d055", False),
    (972, 0xc0, 0x04, 0x008e, 0x3222, 2, "0355", False),
    (974, 0x40, 0x04, 0x0083, 0x0000, 2, "3203", False),
    (976, 0xc0, 0x0c, 0x008e, 0x0020, 1, "55", False),
)
MOTOR_TABLE = bytes.fromhex(
    "c7e5ef433a2e0625801fcd1b1e190b1767150814ea12eb1118115810b00f150f930e130ea20d3d0dde0c850c350ce80ba00b5a0b1c0be10aac0a750a440a140a"
    "e609bd0992096c09470923090009e008bf08a108850868084d0832081808ff07e807d207ba07a40790077b076707540742072f071d070d07fb06eb06db06cc06"
    "bd06ae06a00692068406760668065c064f06430637062b061f0614060906fe05f405e805de05d405ca05c105b805ae05a5059b0593058a058205790570056905"
    "6105580551054a0541053a0533052c0525051d051605100509050205fc04f604f004e904e304dd04d704d104cb04c504c004ba04b504af04aa04a504a0049a04"
    "950490048b04860481047c04780473046e046904650461045c04580454044f044b04470443043e043a04360432042e042a04260422041f041b04170413041004"
    "0c04090405040204fe03fb03f703f403f103ed03ea03e703e403e003dd03da03d703d303d103ce03ca03c803c503c203bf03bc03b903b603b303b103ae03ab03"
    "a803a603a303a0039e039b0398039603930391038e038c03890387038403820380037d037b0378037603740371036f036d036b03680366036403620360035e03"
    "5b03590357035503530351034f034d034b03490347034503430341033f033d033b033903370336033403310330032e032c032a03290327032503230321032003"
)

# One scanner, one observed startup, no arbitrary USB replay interface.
class Sequence:
    def __init__(self, dev, sleep=time.sleep, clock=time.monotonic):
        self.dev, self.sleep, self.clock = dev, sleep, clock
        self.pulses = 0
        self.gpio_initial = None
        self.insertion_verified = False
        self.motion_authorized = False
        self.executing = False
        self.finished = False
        self.first_completed = False
        self.load_completed = False
        self.eject_verified = False
        self.stage = 'preflight'

    def get(self, br, wv, wi, length):
        return bytes(self.dev.ctrl_transfer(0xc0, br, wv, wi, length, timeout=2000))

    def expect(self, br, wv, wi, expected, label=''):
        result = self.get(br, wv, wi, len(expected))
        if result != expected:
            raise RuntimeError(f'{self.stage}: {label or "checkpoint"} {br:02x}/{wv:04x}/{wi:04x}: '
                               f'expected {expected.hex()}, got {result.hex()}')
        return result

    def reg(self, n, expected):
        return self.expect(4, 0x008e, (n<<8)|0x22, bytes([expected,0x55]), f'reg {n:02x}')

    def status(self, expected):
        return self.expect(4, 0x018e, 0x0122, expected.to_bytes(2,'big'), 'status')

    def out(self, br, wv, wi, data):
        if (br,wv,wi)==(4,0x0083,0):
            if len(data)%2:
                raise RuntimeError('Malformed register payload')
            if 0x0f in data[::2] and not (data==b'\x0f\x01' and self.executing and self.motion_authorized and self.insertion_verified and (1<=self.pulses<=2 or (self.pulses==3 and self.load_completed and self.eject_verified and self.stage=="normal eject"))):
                raise RuntimeError('Execute register forbidden outside authorized motion')
        if self.dev.ctrl_transfer(0x40, br, wv, wi, data, timeout=2000) != len(data):
            raise RuntimeError('Unexpected OUT completion; no retry')

    def ack(self):
        self.expect(0x0c, 0x008e, 0x0020, b'\x55', 'write acknowledgement')

    def regs(self, data):
        # Execute is deliberately separate, with its own budget.
        if len(data)%2 or 0x0f in data[::2]:
            raise RuntimeError('Unexpected execute register in configuration')
        self.out(4, 0x0083, 0, data)
        self.ack()

    def initialize(self):
        self.stage = 'cold preflight'
        self.reg(1,0)
        self.status(0x4055) # user's observed cold baseline, no inserted holder
        self.expect(0x0c,0x008a,0x26fe,b'\x00','chip ID')
        self.dev.set_configuration()  # endpoint validation, no bus reset
        self.stage = 'captured initialization'
        print('Cold empty scanner confirmed; applying captured startup configuration.',flush=True)
        for packet,bm,br,wv,wi,wl,hexdata,delay in STARTUP:
            data=bytes.fromhex(hexdata)
            if delay:self.sleep(0.023)
            # Capture packet 936: FE at startup; FF also observed at shutdown
            # (2426), and the live v9 test saw FF at startup. Preserve the
            # original low bit rather than imposing the capture's GPIO byte.
            # Only these four exact packet positions may adapt.
            if packet==936:
                observed=self.get(br,wv,wi,2)
                if observed not in (b'\xfe\x55',b'\xff\x55'):
                    raise RuntimeError(f'Unexpected GPIO startup value {observed.hex()}; no continuation')
                self.gpio_initial=observed[0]
                print(f'GPIO 31 initial={self.gpio_initial:02x}; preserving bit 0 during captured bit-7 toggle.',flush=True)
                continue
            if packet in (938,942,944):
                if self.gpio_initial not in (0xfe,0xff):
                    raise RuntimeError('Missing GPIO baseline')
                lowered=self.gpio_initial & 0x7f
                if packet==938:data=bytes((0x31,lowered))
                elif packet==942:data=bytes((lowered,0x55))
                else:data=bytes((0x31,self.gpio_initial))
            if bm==0x40:
                self.out(br,wv,wi,data)
            elif (packet,bm,br,wv,wi,wl)==(310,0xc0,4,0x008a,0x000f,64):
                # Final block of the sequential memory read. Its payload is
                # neither a status word nor input to any scanner command.
                observed=self.get(br,wv,wi,wl)
                if len(observed)!=wl:
                    raise RuntimeError(f'{self.stage}: capture packet 310 returned {len(observed)}/{wl} bytes')
                print('Startup data read complete (64 bytes). Checking scanner status.',flush=True)
            else:
                self.expect(br,wv,wi,data,f'capture packet {packet}')
            if packet==946:
                self.reg(0x31,self.gpio_initial)
                print('GPIO 31 restored and verified.',flush=True)
        self.reg(1,0x22)
        self.status(0xd055)
        self.stage='await insertion'
        print('STARTUP OK: scanner status d055; zero motor execute pulses.',flush=True)


    def wait_insert(self, seconds=120, holder_label="EMPTY HOLDER"):
        import usb.core
        if self.stage != "await insertion" or self.pulses or self.finished:
            raise RuntimeError("Invalid insertion phase")
        print(f'INSERT {holder_label} NOW, loosely to the normal stop. Do not push further.',flush=True)
        end=self.clock()+seconds
        while self.clock()<end:
            holder_wait_check(self)
            try:
                ev=bytes(self.dev.read(0x83,1,timeout=100))
            except usb.core.USBTimeoutError:
                continue
            # An event already read must not be discarded on a cancel race.
            holder_wait_commit(self)
            print('Insertion event:',ev.hex(),flush=True)
            if ev != b'\x08':
                raise RuntimeError('Unexpected hardware event; no motor commands')
            self.status(0xd855)
            self.sleep(0.51)
            self.status(0xd855)
            self.reg(0x32,0x07)
            self.insertion_verified=True
            self.stage="insertion verified"
            print("INSERTION VERIFIED: event 08, status d855, register 32=07.",flush=True)
            return
        holder_wait_check(self)
        raise RuntimeError(f'No insertion event within {seconds} seconds; no motor commands')

    def upload_curve(self):
        if not (self.motion_authorized and self.insertion_verified and self.stage in ("first observed insertion movement","second observed insertion movement","normal eject")):
            raise RuntimeError("Motor table upload outside authorized load")
        if len(MOTOR_TABLE)!=512:raise RuntimeError('Invalid motor table length')
        for address in ('00c0001000020000','0000011000020000'):
            self.out(4,0x0082,1,bytes.fromhex(address));self.ack()
            if self.dev.write(0x02,MOTOR_TABLE,timeout=2000)!=512:
                raise RuntimeError('Short motor table upload')
            self.expect(0x0c,0x008e,0x0018,b'\x02','bulk upload acknowledgement')

    def execute(self, initial, target, allowed, deadline=3.0):
        if not self.motion_authorized or not self.insertion_verified or self.finished:
            raise RuntimeError('Motion not authorized')
        phases = (('first observed insertion movement',0xd855,0xf055),
                  ('second observed insertion movement',0xf055,0xd855),
                  ('normal eject',0xd855,0xf855))
        if self.pulses>=len(phases):raise RuntimeError('Motor pulse budget exhausted')
        if (self.stage,initial,target)!=phases[self.pulses]:
            raise RuntimeError('Unexpected motion phase or status target')
        if self.pulses==1:
            if not self.first_completed:raise RuntimeError('First movement not verified')
            # v11: confirmed F055 twice at end of movement 1. After the
            # captured second configuration, D055 was seen on actual hardware.
            # Capture has NO status read between the configuration and execute.
            # Permit precisely this single-bit variant only here; never allow
            # busy/data-ready bits or reuse this exception elsewhere.
            pre=self.get(4,0x018e,0x0122,2)
            if pre not in (b'\xf0\x55',b'\xd0\x55'):
                raise RuntimeError(f'Second pre-execute status unexpected: {pre.hex()}')
            print(f'Second pre-execute status {pre.hex()} (first completion verified).',flush=True)
        else:
            if self.pulses==2 and not (self.load_completed and self.eject_verified):
                raise RuntimeError('Normal eject not authorized')
            self.status(initial)
        self.pulses+=1 # count even if completion is ambiguous
        print(f'Motor operation {self.pulses}/3 maximum; expected terminal {target:04x}',flush=True)
        # Exactly the captured execute; never automatically retry.
        self.executing=True
        try:self.out(4,0x0083,0,b'\x0f\x01')
        finally:self.executing=False
        self.ack()
        end=self.clock()+deadline
        last=None;seen_busy=False
        while self.clock()<end:
            data=self.get(4,0x018e,0x0122,2)
            status=int.from_bytes(data,'big')
            if status!=last:
                print(f'  motor status {status:04x}',flush=True);last=status
            if status==target:
                if not seen_busy:raise RuntimeError('Terminal status arrived without an observed busy transition')
                self.sleep(0.016);self.status(target)
                if self.pulses==1:self.first_completed=True
                return
            if status in allowed:seen_busy=True
            elif status!=initial:
                raise RuntimeError(f'Unexpected motor status {status:04x}; stopping, no recovery')
            self.sleep(0.015)
        raise RuntimeError(f'Motor completion deadline exceeded (last={last}); no recovery')

    def load(self):
        if not self.insertion_verified or self.stage!='insertion verified' or self.pulses or self.finished:
            raise RuntimeError('Load requires fresh verified insertion')
        self.motion_authorized=True
        try:self._load_once()
        except BaseException:
            self.finished=True
            raise
        finally:self.motion_authorized=False

    def _load_once(self):
        self.stage='first observed insertion movement'
        self.regs(bytes.fromhex('3205'))
        self.expect(4,0x018e,0x0022,b'\xf0\x55','secondary status')
        self.status(0xd855)
        self.regs(bytes.fromhex('0218ae00afff3d003e1a3f22'))
        self.upload_curve()
        self.execute(0xd855,0xf055,{0xd955,0xd155,0xf155})
        self.stage='second observed insertion movement'
        self.regs(bytes.fromhex('1c00021c3d013e173f427d007e757f308a008b008c008d008e008f00900091009200ae00afff'))
        self.upload_curve()
        self.execute(0xf055,0xd855,{0xd155,0xd955})
        self.stage='post-load observed idle configuration'
        # First housekeeping block after successful second movement (1614-1657).
        for payload in ('36fc','3a00','36fc','330e'):self.regs(bytes.fromhex(payload))
        self.sleep(0.105)
        self.reg(0x31,0xf7)
        self.expect(4,0x018e,0x0022,b'\xf0\x55','secondary status')
        self.status(0xd855)
        for payload in ('36fc','3a00','36fc','330e'):self.regs(bytes.fromhex(payload))
        self.reg(0x32,0x05);self.regs(bytes.fromhex('3205'))
        self.status(0xd855)
        self.stage='load complete'
        self.load_completed=True
        print('LOAD CHECKPOINT OK: both observed terminal states matched. Verify holder physically.',flush=True)

    def idle_housekeeping(self):
        # Exact repeated loaded-idle block observed in packets 1660–1687.
        self.reg(0x31,0xf7)
        self.expect(4,0x018e,0x0022,b'\xf0\x55','secondary status')
        self.status(0xd855)
        for payload in ('36fc','3a00','36fc','330e'):self.regs(bytes.fromhex(payload))
        self.reg(0x32,0x05);self.regs(bytes.fromhex('3205'))

    def wait_eject_button(self, seconds=30):
        import usb.core
        if self.finished or not self.load_completed or self.pulses!=2 or self.stage!='load complete':
            raise RuntimeError('Cannot wait for eject from unknown position')
        self.stage='await normal eject'
        print('PRESS PHYSICAL EJECT BUTTON NOW (30 seconds).',flush=True)
        end=self.clock()+seconds
        while self.clock()<end:
            self.idle_housekeeping()
            try:ev=bytes(self.dev.read(0x83,1,timeout=100))
            except usb.core.USBTimeoutError:
                self.sleep(0.105);continue
            print('Eject event:',ev.hex(),flush=True)
            # Exact event observed immediately before the reference eject in this capture.
            if ev!=b'\x44':raise RuntimeError('Unexpected event; no eject issued')
            self.eject_verified=True
            return
        raise RuntimeError('No matching eject event; no eject issued')

    def eject(self):
        if self.finished or self.stage!='await normal eject' or not self.load_completed or not self.eject_verified or self.pulses!=2:
            raise RuntimeError('Eject requires successful load and fresh button event in same session')
        self.stage='normal eject';self.motion_authorized=True
        try:
            # Capture packets 2200–2371. Not a recovery path.
            self.expect(4,0x018e,0x0022,b'\xf0\x55','secondary status')
            self.sleep(0.504)
            self.reg(0x32,0x05);self.regs(bytes.fromhex('3205'))
            self.status(0xd855)
            for payload in ('36fc','338e'):self.regs(bytes.fromhex(payload))
            self.reg(0x32,0x05);self.regs(bytes.fromhex('3207'))
            self.status(0xd855);self.regs(bytes.fromhex('0908'))
            self.regs(bytes.fromhex('1c0002183d003e0c3f127d007e757f308a008b008c008d008e008f00900091009200ae00afff'))
            self.upload_curve()
            self.execute(0xd855,0xf855,{0xd955,0xf955})
            self.regs(bytes.fromhex('0900'))
            self.stage='eject complete'
            print('EJECT CHECKPOINT OK. Remove holder only if loose and accessible.',flush=True)
        finally:self.motion_authorized=False;self.finished=True


def self_test():
    from collections import deque
    class Fake:
        def __init__(self, gpio=0xfe, bad_readback=False, bad_status=False, bad_restore=False, sample=None, fail_at=None):
            self.q=deque([(0xc0,4,0x008e,0x0122,b'\x00\x55'),(0xc0,4,0x018e,0x0122,b'\x40\x55'),(0xc0,0x0c,0x008a,0x26fe,b'\x00')]);self.writes=[]
            for packet,bm,br,wv,wi,_,hexdata,_ in STARTUP:
                p=bytes.fromhex(hexdata)
                if packet==310 and sample is not None:p=sample
                if packet==fail_at:p=bytes(len(p))
                if packet==936:p=bytes((gpio,0x55))
                if packet==938:p=bytes((0x31,gpio&0x7f))
                if packet==942:p=bytes(((gpio&0x7f) ^ (0x02 if bad_readback else 0),0x55))
                if packet==944:p=bytes((0x31,gpio))
                if packet==954 and bad_status:p=b'\x12\x55'
                self.q.append((bm,br,wv,wi,p))
                if packet==946:self.q.append((0xc0,4,0x008e,0x3122,bytes((gpio ^ (2 if bad_restore else 0),0x55))))
            self.q.extend([(0xc0,4,0x008e,0x0122,b'\x22\x55'),(0xc0,4,0x018e,0x0122,b'\xd0\x55')])
        def set_configuration(self):pass
        def ctrl_transfer(self,bm,br,wv,wi,data,timeout=None):
            a,b,c,d,p=self.q.popleft();assert (a,b,c,d)==(bm,br,wv,wi)
            if bm==0x40:
                assert data==p;self.writes.append(p);return len(p)
            if (br,wv,wi)==(4,0x008a,0x000f) and len(p) in (63,65):
                assert data==64;return p
            assert data==len(p);return p
    for initial in (0xfe,0xff):
        baseline=None
        for sample in (None,bytes(39)+b'\xfc'+b'\xff'*24,bytes(41)+b'\xff'*23,
                       bytes(64),bytes(range(64)),b'\xff'*64,bytes(50)+b'\x03'*14):
            f=Fake(initial,sample=sample)
            seq=Sequence(f,sleep=lambda x:None)
            seq.initialize()
            assert not f.q and seq.pulses==0 and len(f.writes)==69
            if baseline is None:baseline=f.writes
            assert f.writes==baseline
            assert bytes((0x31,initial&0x7f)) in f.writes and bytes((0x31,initial)) in f.writes
    for sample,fail_at,packet in [(bytes(63),None,310),(bytes(65),None,310),
                                 (bytes(64),312,312),(bytes(64),314,314)]:
        f=Fake(sample=sample,fail_at=fail_at)
        seq=Sequence(f,sleep=lambda x:None)
        try:seq.initialize()
        except RuntimeError as exc:assert f'packet {packet}' in str(exc)
        else:raise AssertionError('Missed length or scanner status mismatch')
        assert seq.pulses==0 and len(f.writes)==52
    print('PASS: packet 310 payload independent, lengths and status checks enforced.')
    for opts,expected in [({'gpio':0xfc},'Unexpected GPIO'),({'bad_readback':True},'capture packet 942'),({'bad_status':True},'capture packet 954'),({'bad_restore':True},'reg 31')]:
        f=Fake(**opts);s=Sequence(f,sleep=lambda x:None)
        try:s.initialize()
        except RuntimeError as e:assert expected in str(e),str(e)
        else:raise AssertionError('Bad checkpoint accepted')
        assert s.pulses==0
    f=Fake();s=Sequence(f,sleep=lambda x:None)
    try:s.out(4,0x0083,0,b'\x0f\x01')
    except RuntimeError:pass
    else:raise AssertionError('Execute register allowed')
    assert not f.writes
    for f in (Fake(),):
        s=Sequence(f,sleep=lambda x:None)
        for call in (s.load,s.upload_curve,lambda:s.execute(0xd855,0xf055,{0xd955})):
            try:call()
            except RuntimeError:pass
            else:raise AssertionError('Unauthorized motion accepted')
        assert not f.writes
    class MotionFake:
        def __init__(self,statuses):self.statuses=iter(statuses);self.writes=[]
        def ctrl_transfer(self,bm,br,wv,wi,data,timeout=None):
            if bm==0x40:self.writes.append(data);return len(data)
            if (br,wv,wi)==(0x0c,0x008e,0x0020):return b'\x55'
            return next(self.statuses).to_bytes(2,'big')
    def armed(m):
        s=Sequence(m,sleep=lambda x:None);s.stage='first observed insertion movement';s.insertion_verified=s.motion_authorized=True;return s
    for states,good in [([0xd855,0xd955,0xd155,0xf155,0xf055,0xf055],True),([0xd855,0x1234],False),([0xd855,0xf055],False)]:
        m=MotionFake(states);s=armed(m)
        try:s.execute(0xd855,0xf055,{0xd955,0xd155,0xf155})
        except RuntimeError:
            assert not good
        else:assert good
        assert s.pulses==1 and m.writes==[b'\x0f\x01']
        s.pulses=3
        try:s.execute(0xd855,0xf055,{0xd955})
        except RuntimeError:pass
        else:raise AssertionError('Third execute allowed')
        assert len(m.writes)==1
    print('PASS: v10 initialization tests, unauthorized motion refusal, captured busy transition, unexpected-state stop, busy verification, three-pulse budget.')
    return 0




def check_ready(seq):
    """Read-only readiness gate; never authorize writes or motion."""
    seq.stage = 'read-only readiness'
    state = seq.get(4, 0x008e, 0x0122, 2)
    status = seq.get(4, 0x018e, 0x0122, 2)
    chip = seq.get(0x0c, 0x008a, 0x26fe, 1)
    print(f'Readiness: state={state.hex()} status={status.hex()} chip={chip.hex()}', flush=True)
    if (state, status, chip) != (b'\x00\x55', b'\x40\x55', b'\x00'):
        print('NOT READY: the exact known cold-empty signature is required.', flush=True)
        if state == b'\x22\x55':
            print('Register 01 indicates the scanner is still initialized (22).', flush=True)
        print('No writes or motor commands issued. Do not insert or force the holder.', flush=True)
        print('Close other scanning software. With holder out, disconnect scanner power AND USB,', flush=True)
        print('wait 30 seconds, reconnect, power on, and run --check-ready again before scanning.', flush=True)
        return False
    print('READY: known cold-empty signature matched. No writes or motor commands issued.', flush=True)
    return True


def readiness_self_test():
    import contextlib, io
    class ReadOnly:
        def __init__(self, responses):
            self.responses = iter(responses)
            self.calls = []
        def ctrl_transfer(self, bm, br, wv, wi, size, timeout=None):
            assert bm == 0xc0, 'Readiness must never write'
            self.calls.append((bm, br, wv, wi, size))
            return next(self.responses)
    expected_calls = [(0xc0, 4, 0x008e, 0x0122, 2), (0xc0, 4, 0x018e, 0x0122, 2), (0xc0, 0x0c, 0x008a, 0x26fe, 1)]
    cases = [(b'\x00\x55', b'\x40\x55', b'\x00', True),
             (b'\x22\x55', b'\xd0\x55', b'\x00', False),
             (b'\x22\x55', b'\x40\x55', b'\x00', False),
             (b'\x00\x55', b'\x48\x55', b'\x00', False),
             (b'\x00\x55', b'\x40\x55', b'\x01', False),
             (b'\x00', b'\x40\x55', b'\x00', False),
             (b'\x00\x54', b'\x40\x55', b'\x00', False)]
    with contextlib.redirect_stdout(io.StringIO()):
        for state,status,chip,ready in cases:
            f=ReadOnly((state,status,chip))
            assert check_ready(Sequence(f)) == ready
            assert f.calls == expected_calls
    print('PASS: 7 read-only readiness cases; initialized, wrong status/chip, and malformed state refused.')


# ----------------------------------------------------------------------
# Engine boundary. The calibration replay and its snapshot validators
# were removed entirely. The installed of135i v0.2.11 package owns all
# calibration, scan preparation, positioning, acquisition, and park.
# Upstream source: https://github.com/cgillinger/opticfilm135i-linux
# No upstream algorithm or motor tables are modified by this bridge.
from pathlib import Path
import os, json, logging, inspect, types, re
from datetime import datetime
ROOT = Path(__file__).resolve().parent

class EngineRefusal(RuntimeError): pass

class HolderWaitCancelled(Exception):
    """User stopped a read-only holder wait before loading was authorized."""

def holder_wait_check(seq):
    control=getattr(seq,'wait_control',None)
    if control is not None:control.check()

def holder_wait_commit(seq):
    control=getattr(seq,'wait_control',None)
    if control is not None:control.commit()

def job_cancel_requested(seq):
    control=getattr(seq,'wait_control',None)
    return control is not None and control.is_requested()



def upstream_modules():
    """No USB access. Validate dependencies and pinned source before load."""
    root = ROOT / 'driver'
    metadata = root / 'pyproject.toml'
    if not metadata.is_file() or not re.search(r'^\s*version\s*=\s*["\']0\.2\.11["\']', metadata.read_text(encoding='utf8'), re.M):
        raise EngineRefusal('Expected the original driver v0.2.11 installed by Setup-Windows.bat. No USB access.')
    # safety imports fcntl for the Linux process lock. The native program
    # owns WinMutex across the entire operation; never call UsbIo.open().
    if sys.platform == 'win32' and 'fcntl' not in sys.modules:
        sys.modules['fcntl'] = types.ModuleType('fcntl')
    sys.path.insert(0, str(root))
    import numpy as np
    from of135i import device, usbio, safety, tables, image, tables_load
    for mod in (device, usbio, safety, tables, image, tables_load):
        if not Path(mod.__file__).resolve().is_relative_to(root.resolve()):
            raise EngineRefusal('Unexpected upstream module path: '+str(mod.__file__))
    # Check the actual installed API rather than quietly adapting unknown versions.
    inspect.signature(usbio.UsbIo).bind(object(), readonly=False)
    inspect.signature(device.Scanner).bind(object())
    inspect.signature(device.Scanner.initialize).bind(object(), dpi=3600, ir=False, prep=True)
    inspect.signature(device.Scanner.scan).bind(object(), frame=1, dpi=3600, ir=False)
    inspect.signature(device.Scanner.eject).bind(object())
    if not callable(getattr(device,'park_complete_status_matches',None)):
        raise EngineRefusal('Missing upstream park completion predicate')
    from PIL import Image, ImageCms
    import tifffile
    ImageCms.createProfile('sRGB')
    inspect.signature(device.Scanner._plain_calibration).bind(object())
    inspect.signature(device.Scanner._operation).bind(object(), 'calibration')
    for attr in ('verify_start_state','StartState','HardwareSession','GuardedDevice'):
        if not hasattr(safety,attr):raise EngineRefusal('Unsupported upstream safety API: '+attr)
    # Verify the two mechanical load moves use the same mode and feed length
    # as our hardware-validated v12. This is a nominal equivalence, not an
    # absolute position measurement. Scan geometry remains upstream's.
    moves = load_geometry(tables_load.LOAD.ops)
    if moves != [(0x18,0x1a22),(0x1c,0x11742)]:
        raise EngineRefusal(f'Upstream load geometry differs: {moves!r}; no hardware access')
    # Reject an incompatible preparation profile before any USB access.
    for phase in (tables.PREP, tables.AFE_BASE):
        for op in phase.ops:
            if op.kind == 'bo' or (op.kind == 'cw' and op.wv == 0x0083 and safety.has_execute_pulse(op.data)):
                raise EngineRefusal('Unexpected motor execute or bulk upload in upstream preparation profile')
    print('Engine: of135i v0.2.11; numpy',np.__version__,'; source',device.__file__,flush=True)
    print('Mechanical reference: upstream and validated v12 load use mode 18 / 6690 and mode 1c / 71490.',flush=True)
    return types.SimpleNamespace(np=np,device=device,usbio=usbio,safety=safety,tables=tables,image=image)

def load_geometry(ops):
    regs={};moves=[]
    for op in ops:
        if op.kind!='cw' or (op.br,op.wv,op.wi)!=(4,0x0083,0):continue
        data=bytes(op.data)
        if len(data)%2:raise EngineRefusal('Malformed upstream register batch')
        for r,v in zip(data[::2],data[1::2]):
            regs[r]=v
            if (r,v)==(0x0f,1):
                if not all(x in regs for x in (2,0x3d,0x3e,0x3f)):
                    raise EngineRefusal('Missing load geometry register')
                moves.append((regs[2], (regs[0x3d]<<16)|(regs[0x3e]<<8)|regs[0x3f]))
    return moves

class ReadTiming:
    """Only the scanner thread writes samples. Defer logging until motion ends."""
    def __init__(self):
        self.start=self.window=time.perf_counter()
        self.cpu=time.process_time()
        self.cores=os.cpu_count() or 1
        self.last=None
        self.samples=[]
        self.reset()

    def reset(self):
        self.n=self.gaps=self.slow=self.total=0
        self.gap=self.wait=self.write=0.0

    def record(self,before,after,size):
        gap=0 if self.last is None else before-self.last
        self.last=after
        self.n+=1
        self.total+=size
        self.gap=max(self.gap,gap)
        self.wait=max(self.wait,after-before)
        self.gaps+=gap>=0.05
        self.slow+=after-before>=0.25
        if after-self.window>=5:self.sample(after)

    def sample(self,now):
        cpu=time.process_time()
        elapsed=max(now-self.window,1e-6)
        self.samples.append((now-self.start,self.n,self.total/elapsed/1e6,
            100*(cpu-self.cpu)/elapsed/self.cores,self.gap*1000,self.wait*1000,
            self.write*1000,self.gaps,self.slow))
        self.cpu=cpu
        self.window=now
        self.reset()

    def report(self):
        print('7200 timing from first image chunk, ~5s intervals: end_s reads MB/s OpenFilm_CPU_pct max_gap_ms max_read_ms max_sink_ms gaps>=50ms reads>=250ms')
        for row in self.samples:
            print('USB7200 %.2f %d %.2f %.1f %.2f %.2f %.2f %d %d'%row)


class EngineTransport:
    """Adapt native usbscan I/O to upstream's guarded PyUSB-shaped device.

    The original NativeDevice is owned/closed by the enclosing WinMutex
    scope. No USB detach/configure/reset, no retries. A failed acquisition
    must not be followed by our old normal eject sequence.
    """
    timing=None
    idVendor=0x07b3;idProduct=0x1436;bus=address=0
    def __init__(self, raw):
        self.raw=raw;self.stage='preparation';self.bytes_in=0;self.read_count=0
        self.engine_writes=0;self.execute_count=0;self.execute_limit=None
        self.park_sample=None
        self.cancel_probe=None;self.probe_regs={};self.probe_bulk=[];self.probe_printed=False;self.probe_phase=''
    def ctrl_transfer(self,bm,br,wv,wi,data_or_wLength,timeout=None):
        if self.probe_phase=='park' and (bm,br,wv,wi,data_or_wLength)==(0xc0,4,0x018e,0x0122,2):
            result=self.raw.ctrl_transfer(bm,br,wv,wi,data_or_wLength,timeout=timeout)
            if len(result)!=data_or_wLength:raise RuntimeError('Short control IN')
            signature=bytes(result)
            if signature!=self.park_sample:
                print('Park status:',signature.hex(),flush=True)
                self.park_sample=signature
            return result
        if bm==0x40:
            data=bytes(data_or_wLength) if data_or_wLength is not None else b''
            if (br,wv,wi)==(4,0x0083,0):
                if len(data)%2:raise EngineRefusal('Odd register payload')
                pulses=sum((r,v)==(0x0f,1) for r,v in zip(data[::2],data[1::2]))
                if self.execute_limit is not None and self.execute_count+pulses>self.execute_limit:
                    raise EngineRefusal('Warm LOAD motor budget exhausted; no command sent')
                if pulses and self.stage=='preparation':
                    raise EngineRefusal('Unexpected execute during scan preparation; no command sent')
            result=self.raw.ctrl_transfer(bm,br,wv,wi,data,timeout=timeout)
            if result!=len(data):raise RuntimeError('Short control OUT')
            self.engine_writes+=1
            if self.cancel_probe is not None and (br,wv,wi)==(4,0x0083,0):
                self.probe_regs.update(zip(data[::2],data[1::2]))
            if (br,wv,wi)==(4,0x0083,0):self.execute_count+=pulses
            return result
        if bm!=0xc0:raise EngineRefusal('Unsupported request direction')
        result=self.raw.ctrl_transfer(bm,br,wv,wi,data_or_wLength,timeout=timeout)
        if len(result)!=data_or_wLength:raise RuntimeError('Short control IN')
        return result
    def read(self,endpoint,size_or_buffer,timeout=None):
        watch=self.timing if endpoint==0x81 else None
        if watch is not None:before=time.perf_counter()
        data=self.raw.read(endpoint,size_or_buffer,timeout=timeout)
        if watch is not None:watch.record(before,time.perf_counter(),len(data))
        if endpoint==0x81:
            # The upstream read operations represent exact captured chunks.
            # Never silently concatenate a short block into calibration data.
            if len(data)!=size_or_buffer:raise RuntimeError(f'Short image/calibration block: {len(data)}/{size_or_buffer}; no retry')
            self.bytes_in+=len(data);self.read_count+=1
            if self.cancel_probe is not None and not self.probe_printed and self.cancel_probe():
                self.probe_printed=True
                print('CANCEL DURING ENGINE: finishing safe operation; diagnostic only: '+json.dumps({
                    'phase':self.probe_phase,'reads':self.read_count,'bytes':self.bytes_in,
                    'register_writes':{f'{r:02x}':f'{v:02x}' for r,v in sorted(self.probe_regs.items())},
                    'recent_bulk_uploads':self.probe_bulk},sort_keys=True),flush=True)
            if self.read_count==1:print(f'LIVE SENSOR DATA: {len(data)} bytes received.',flush=True)
            elif self.read_count%512==0:print(f'Live bulk IN: {self.bytes_in:,} bytes',flush=True)
        return data
    def write(self,endpoint,data,timeout=None):
        if self.stage=='preparation':raise EngineRefusal('Unexpected bulk upload during preparation')
        result=self.raw.write(endpoint,data,timeout=timeout)
        if result!=len(data):raise RuntimeError('Short bulk OUT')
        if self.cancel_probe is not None:
            import hashlib
            self.probe_bulk.append([endpoint,len(data),hashlib.sha256(bytes(data)).hexdigest()]);self.probe_bulk=self.probe_bulk[-12:]
        return result

def verify_handoff(seq):
    # Verify the hardware-confirmed v12 terminal state again without writes or motion.
    if not(seq.load_completed and seq.pulses==2 and seq.stage=='load complete' and not seq.finished):
        raise EngineRefusal('No completed v12 load in this session')
    seq.reg(1,0x22);seq.status(0xd855)
    seq.expect(4,0x018e,0x0022,b'\xf0\x55','data engine idle')
    seq.reg(0x32,0x05)
    print('HANDOFF OK: loaded-idle signature and both v12 moves verified.',flush=True)


def negative_to_jpeg(source, dest=None, *, film='color', gamma=2.2, rotate=0):
    """Convert an aligned, linear RGB16 negative. No USB or scanner access."""
    import numpy as np
    import tifffile
    from PIL import Image, ImageCms
    source=Path(source)
    dest=Path(dest) if dest else source.with_suffix('.jpg')
    if dest.exists():
        raise FileExistsError(f'JPEG already exists: {dest}; rename or remove it before converting again.')
    if film not in ('color','bw') or not (0.5 <= gamma <= 4.0) or rotate not in (0,90,180,270):
        raise ValueError('Invalid conversion settings')
    arr=tifffile.imread(source)
    if arr.dtype.kind!='u' or arr.dtype.itemsize!=2 or arr.ndim!=3 or arr.shape[2]!=3:
        raise ValueError(f'Expected aligned 16-bit RGB negative TIFF, got {arr.shape} {arr.dtype}')
    # V20 saves the full aligned overscan. Reuse the existing driver's aperture
    # measurement rather than guessing an edge. Preserve all pixels if unsure.
    root=ROOT/'driver'
    try:
        if str(root) not in sys.path:sys.path.insert(0,str(root))
        from of135i import aperture_crop
        if not Path(aperture_crop.__file__).resolve().is_relative_to(root.resolve()):
            raise ImportError('Unexpected aperture module location')
        cov=aperture_crop.measure_coverage(arr,dpi=3600)
        if cov.verified:
            arr=aperture_crop.crop_to_aperture(arr,cov,dpi=3600)
            print(f'Aperture crop verified: {cov.reason}',flush=True)
        else:print(f'Aperture crop not verified; retaining full overscan: {cov.reason}',flush=True)
    except (ImportError,AttributeError,ValueError) as e:
        print(f'Aperture measurement unavailable; retaining full overscan: {e}',flush=True)
    return render_jpeg(arr,dest,film=film,gamma=gamma,rotate=rotate)

def render_jpeg(arr,dest,*,film='color',gamma=2.2,rotate=0,dpi=3600):
    """V21's hardware-tested output pipeline, accepting an already cropped array."""
    import numpy as np
    from PIL import Image, ImageCms
    dest=Path(dest)
    if dest.exists():raise FileExistsError(str(dest))
    h,w=arr.shape[:2]
    # Exclude outer edges from exposure estimates. Never discard pixels based
    # on those estimates. Use optical density and per-channel endpoints to
    # remove the orange film mask before converting to 8-bit display data.
    dy,dx=h//20,w//20
    step=max(1,int((h*w/400000)**0.5))
    sample=arr[dy:h-dy or h:step,dx:w-dx or w:step]
    axis=np.maximum(np.arange(65536,dtype=np.float64),1)
    def lut(channel):
        dark,light=np.percentile(sample[...,channel],[0.5,99.5])
        dark=max(float(dark),1.0);light=max(float(light),dark*1.01)
        density=np.clip(np.log(light/axis)/np.log(light/dark),0,1)
        return np.rint(255*density**(1/gamma)).astype(np.uint8)
    if film=='bw':
        pixels=lut(1)[arr[...,1]]
    else:
        pixels=np.empty(arr.shape,dtype=np.uint8)
        for c in range(3):pixels[...,c]=lut(c)[arr[...,c]]
    # Same sensor-to-display transform used by upstream positive output.
    pixels=np.rot90(pixels,3)[:,::-1]
    if rotate:pixels=np.rot90(pixels,rotate//90)
    im=Image.fromarray(np.ascontiguousarray(pixels)).convert('RGB')
    profile=ImageCms.ImageCmsProfile(ImageCms.createProfile('sRGB')).tobytes()
    # Atomic no-overwrite output; leave the source TIFF completely untouched.
    tmp=dest.with_name(dest.name+'.tmp-'+uuid.uuid4().hex)
    try:
        im.save(tmp,format='JPEG',quality=97,subsampling=0,dpi=(dpi,dpi),icc_profile=profile,optimize=False)
        with Image.open(tmp) as check:
            if check.size!=im.size:raise RuntimeError('JPEG dimensions did not match')
            check.verify()
        # Exclusive final creation prevents accidental replacement of an existing file.
        with dest.open('xb') as target:
            try:
                import shutil
                with tmp.open('rb') as f:shutil.copyfileobj(f,target)
            except BaseException:
                target.close();dest.unlink(missing_ok=True);raise
    finally:tmp.unlink(missing_ok=True)
    print(f'POSITIVE JPEG SAVED: {dest} ({im.width} x {im.height}, {dest.stat().st_size/1048576:.1f} MiB)',flush=True)
    return dest

def cancel_loaded_job(mod, seq, scanner, transport):
    """Cancel only from verified loaded idle, before scan preparation.
    The upstream eject() explicitly supports loaded (00/00) and parked
    (00/01) profiles. Never substitute the post-scan park predicate for LOAD.
    """
    if not job_cancel_requested(seq):return False
    if seq.stage not in ('load complete','warm upstream LOAD'):
        raise EngineRefusal('Cancellation not at a verified load checkpoint')
    def get(wv,wi):
        d=bytes(transport.ctrl_transfer(0xc0,4,wv,wi,2,timeout=2000))
        if len(d)!=2 or d[1]!=0x55:raise EngineRefusal('Invalid loaded cancel preflight reply')
        return d
    def signature():
        return (get(0x008e,0x0122),get(0x018e,0x0122),get(0x018e,0x0022),
                tuple(get(0x008e,(r<<8)|0x22)[0] for r in (0x3b,0x3c)))
    sig=signature()
    print('CANCEL BEFORE SCAN: loaded preflight',sig,flush=True)
    state,status,secondary,regs=sig
    if (state!=b'\x22\x55' or not mod.device.load_status_matches(status,b'\xd8\x55')
            or secondary!=b'\xf0\x55' or regs not in ((0,0),(0,1))
            or not scanner.is_magazine_present()):
        raise EngineRefusal('Loaded cancel not verified; no scan or eject command sent')
    time.sleep(.05)
    if signature()!=sig:raise EngineRefusal('Loaded cancellation signature changed; no motion')
    seq.stage='cancel loaded eject';transport.stage='acquisition'
    before=transport.execute_count
    transport.execute_limit=before+1
    scanner.eject()
    if transport.execute_count!=before+1:
        raise EngineRefusal('Loaded cancel eject did not issue exactly one execute; no retry')
    deadline=time.monotonic()+4
    while time.monotonic()<deadline:
        status=get(0x018e,0x0122)
        if status==b'\xf8\x55':
            time.sleep(.05)
            if get(0x018e,0x0122)==status and get(0x008e,0x0122)==b'\x22\x55':
                seq.stage='strip complete';seq.verified_strip_eject=True
                print('CANCELLED BEFORE ACQUISITION: holder ejected; no images saved.',flush=True)
                return True
        time.sleep(.03)
    raise EngineRefusal('Loaded cancel eject terminal state not verified; no retry')


def cancel_loaded_self_test():
    from types import SimpleNamespace as N
    class Fake:
        def __init__(self,regs=(0,0),status=b'\xd8\x55'):
            self.regs=regs;self.status=status;self.execute_count=0;self.stage='preparation';self.calls=0
        def ctrl_transfer(self,bm,br,wv,wi,n,timeout=None):
            assert bm==0xc0
            if wv==0x018e:return b'\xf0\x55' if wi==0x0022 else self.status
            if wi==0x0122:return b'\x22\x55'
            return bytes((self.regs[(wi>>8)-0x3b],0x55))
        def eject(self):self.calls+=1;self.execute_count+=1;self.status=b'\xf8\x55'
    m=N(device=N(load_status_matches=lambda a,b:a==b))
    for stage in ('load complete','warm upstream LOAD'):
        for requested,regs,status,ok in [(False,(0,0),b'\xd8\x55',False),(True,(0,0),b'\xd8\x55',True),(True,(0,1),b'\xd8\x55',True),(True,(255,255),b'\xd8\x55',False),(True,(0,0),b'\xd9\x55',False)]:
            t=Fake(regs,status);q=N(stage=stage,wait_control=N(is_requested=lambda:requested));scanner=N(eject=t.eject,is_magazine_present=lambda:True)
            try:r=cancel_loaded_job(m,q,scanner,t)
            except EngineRefusal:assert requested and not ok
            else:assert r==ok
            assert t.calls==int(ok)
            if ok:assert q.stage=='strip complete' and q.verified_strip_eject
    print('PASS: ten loaded cancellation cases; cold/warm, one eject, no motion on unsafe preflight.')


def parked_reader(mod,transport,dpi=3600):
    """Normal ejection in the same successful scan session; never recovery."""
    def get(wv,wi):
        d=bytes(transport.ctrl_transfer(0xc0,4,wv,wi,2,timeout=2000))
        if len(d)!=2 or d[1]!=0x55:raise EngineRefusal('Invalid eject preflight reply')
        return d
    state=get(0x008e,0x0122);status=get(0x018e,0x0122)
    regs=tuple(get(0x008e,(r<<8)|0x22)[0] for r in (0x3b,0x3c))
    print(f'Post-scan eject preflight: state={state.hex()} status={status.hex()} 3b/3c={regs}',flush=True)
    if state!=b'\x22\x55' or not mod.device.park_complete_status_matches(status) or dpi not in PROFILES or regs!=((2,0) if dpi==600 else (0,1)):
        raise EngineRefusal('Post-scan park state not verified; no eject requested')
    return get

def eject_after_scan(mod,scanner,transport,dpi=3600):
    get=parked_reader(mod,transport,dpi)
    # The upstream eject checks the presence sensor and blocks the known
    # unsafe base-table state. Do not override either check.
    before=transport.execute_count
    scanner.eject()
    if transport.execute_count-before!=1:
        raise EngineRefusal('Upstream did not issue exactly one eject execute; no retry')
    # The upstream implementation may return on a broad completion class.
    # Verify the actual terminal state previously observed during normal
    # ejection, without issuing any further writes or motion.
    deadline=time.monotonic()+4
    while time.monotonic()<deadline:
        status=get(0x018e,0x0122)
        if status==b'\xf8\x55':
            time.sleep(.05)
            if get(0x018e,0x0122)==status:
                print('EJECT CHECKPOINT OK: remove holder only if loose and accessible.',flush=True)
                return
        elif status==bytes.fromhex('f055'):
            # The user can lift the loose holder before this poll. Only after
            # one completed eject, require the existing empty restart checks.
            # These are read-only and do not create a restart receipt.
            snap=stable_restart_signature(mod,Sequence(transport))
            print('EJECT CHECKPOINT OK: holder already clear, idle verified in three samples.',
                  '/'.join(snap['signature']),flush=True)
            return
        time.sleep(.03)
    raise EngineRefusal(f'Eject terminal status not verified ({status.hex()}); no retry')

def rgb_plan(mod,count):
    if not 2<=count<=6:raise EngineRefusal('RGB batch requires 2–6 frames')
    _,_,holder=strip_modules(mod)
    t=mod.tables
    expected=[]
    for slot in range(1,count+1):
        geom=holder.overscan_geometry(slot,res_units_per_line=2,chunk_lines=t.IMAGE_CHUNK_LINES,
                                       colour_crop_lines=mod.image.align_shift(3600))
        holder.check_feedl(geom.feedl)
        expected.append(geom.chunks*t.IMAGE_CHUNK_LEN)
    print(f'RGB-only batch: {count} individual passes at 3600 DPI, {sum(expected):,} expected image bytes.',flush=True)
    return tuple(expected)

def rgb_batch(mod,scanner,transport,seq,expected,output,base,film,gamma,rotate,keep_negative):
    # Standard single-frame API. Every slot has its own preparation,
    # positioning and return to home. Never call the plain sweep path.
    _,ac,_=strip_modules(mod)
    if scanner.position_offset_mm!=0:raise EngineRefusal('RGB batch requires stock offset')
    start=time.monotonic()
    total=len(expected)
    for k,size in enumerate(expected,1):
        if k>1:
            parked_reader(mod,transport)
            if job_cancel_requested(seq):
                eject_after_scan(mod,scanner,transport)
                break
            transport.stage='preparation'
            seq.stage='RGB preparation'
            scanner.initialize(dpi=3600,ir=False,prep=True)
            transport.stage='acquisition'
        seq.stage=f'RGB frame {k}'
        print(f'Frame {k}/{total}: RGB only, 3600 DPI',flush=True)
        raw,width=scanner.scan(frame=k,dpi=3600,ir=False)
        parked_reader(mod,transport)
        if job_cancel_requested(seq):
            eject_after_scan(mod,scanner,transport)
            break
        last=k==total
        eject_error=None
        if last:
            try:eject_after_scan(mod,scanner,transport)
            except Exception as exc:eject_error=exc
        try:
            if width!=mod.tables.IMAGE_WIDTH or len(raw)!=size:
                raise RuntimeError(f'Unexpected RGB data length for slot {k}: {len(raw)} vs {size}')
            arr=mod.image.align_channels(mod.image.assemble(raw,width),dpi=3600)
            crop=single_crop(arr,ac)
            if not job_cancel_requested(seq):
                save_numbered(crop,output,base,film=film,gamma=gamma,rotate=rotate,keep_negative=keep_negative)
            del crop,arr,raw
        except Exception:
            if not last:eject_after_scan(mod,scanner,transport)
            raise
        if eject_error:raise EngineRefusal(f'RGB eject unverified: {eject_error}') from eject_error
    seq.stage='strip complete';seq.verified_strip_eject=True
    print(f'RGB batch: {time.monotonic()-start:.1f}s, {transport.bytes_in:,} sensor bytes.',flush=True)
    return True

# 3600 dpi visible-only sweep. Each range starts at physical slot 1.
# The six-slot values are the v21/v22 profile. The shorter ranges end
# between adjacent measured apertures, rounded up to whole USB chunks.
RGB_CHUNKS=(233,467,701,934,1168,1401)
RGB_EDGES=((151,5247),(5532,10615),(10909,15981),(16284,21355),(21658,26730),(27032,32108))
RGB_CUTS=(0,5380,10745,16115,21485,26865)
def rgb_geometry(mod,count):
    if count not in range(1,7):raise EngineRefusal('Choose 1 to 6 slots')
    _,_,holder=strip_modules(mod)
    t=mod.tables
    n=RGB_CHUNKS[count-1]
    margin=.75+(n-233)*11.5*25.4/3600
    geom=holder.overscan_geometry(1,res_units_per_line=2,chunk_lines=t.IMAGE_CHUNK_LINES,
        colour_crop_lines=mod.image.align_shift(3600),overscan_mm=margin,offset_mm=0)
    if (geom.frame,geom.feedl,geom.chunks,geom.wire_lines,geom.delivered_lines,
        t.scan_lines_for_chunks(n),t.IMAGE_WIDTH,t.IMAGE_CHUNK_LEN,t.DEFAULT_LINES,
        mod.image.align_shift(3600))!=(1,6562,n,n*23,n*23-24,n*23+8,3762,23*3762*6,5137,12):
        raise EngineRefusal('Unexpected visible scan geometry')
    # Fixed-start model only. These bounds are not position feedback.
    for offset in (5335,5137):
        start=geom.feedl-offset
        end=start+2*t.scan_lines_for_chunks(n)
        holder.check_feedl(start-100)
        holder.check_feedl(end+100)
        if start<1227 or end>65887:raise EngineRefusal('Outside six-frame profile')
    return geom,margin

def rgb_thumbnail(chunks,first,film):
    import numpy as np, io
    from PIL import Image
    y=first+np.arange(0,4800,10)
    x=321+np.arange(0,3200,10)
    planes=[]
    for c in ([1] if film=='bw' else [0,1,2]):
        data=np.empty((480,320),np.float32)
        nums,offsets=np.divmod(y+(24,12,0)[c],23)
        for k in np.unique(nums):
            block=np.frombuffer(chunks[k],dtype='<u2').reshape(23,3762,3)
            mask=nums==k
            data[mask]=block[offsets[mask,None],x,c]
        low,high=np.percentile(data[24:-24,16:-16],(.5,99.5))
        low=max(1.,float(low));high=max(low*1.01,float(high))
        d=np.clip(np.log(high/np.maximum(data,1))/np.log(high/low),0,1)
        planes.append(np.rint(255*d.T**(1/2.2)).astype('uint8'))
    im=Image.fromarray(planes[0] if film=='bw' else np.stack(planes,axis=-1))
    im.thumbnail((160,106))
    out=io.BytesIO();im.save(out,'PNG')
    return out.getvalue()

def archive_complete_rgb(path, chunks, geom):
    """Create an aligned negative from complete immutable sensor chunks only."""
    import numpy as np, tifffile
    if (len(chunks)!=geom.chunks+1 or len(chunks[-1])!=8*3762*6 or
            any(len(b)!=23*3762*6 for b in chunks[:-1]) or
            geom.delivered_lines!=geom.chunks*23-24):
        raise ValueError('Incomplete RGB scan or drain')
    shape=(geom.delivered_lines,3762,3)
    tmp=path.with_suffix('.partial.tif')
    if tmp.exists() or path.exists():raise FileExistsError(str(path))
    # Same stagger correction as align_channels(3600), with bounded scratch RAM.
    dst=tifffile.memmap(tmp,shape=shape,dtype='<u2',photometric='rgb',
                        resolution=(3600,3600),resolutionunit='INCH',metadata=None)
    try:
        for i,block in enumerate(chunks[:-1]):
            src=np.frombuffer(block,dtype='<u2').reshape(23,3762,3)
            for channel,shift in enumerate((24,12,0)):
                row=i*23-shift
                a,b=max(0,row),min(shape[0],row+23)
                if a<b:dst[a:b,:,channel]=src[a-row:b-row,:,channel]
        dst.flush()
    finally:
        del dst
    with tifffile.TiffFile(tmp) as tf:
        page=tf.pages[0]
        if (page.shape!=shape or page.dtype!=np.uint16 or
                sum(page.databytecounts)!=shape[0]*3762*6 or
                page.dataoffsets[-1]+page.databytecounts[-1]>tmp.stat().st_size):
            raise IOError('Negative master verification failed')
    tmp.rename(path)


class RGBStream:
    def __init__(self,mod,seq,count,film,preview):
        import queue
        self.geom,self.margin=rgb_geometry(mod,count)
        self.seq,self.film,self.preview=seq,film,preview
        self.pending=queue.SimpleQueue()
        self.archive_path=None
        self.archived=False
        self.stage_targets={}
        self.stage_frame=getattr(save_numbered,'stage_frame',None)
        if self.stage_frame and film=='color':
            # Boundaries in aligned rows. Red needs 24 more rows than blue.
            cuts=RGB_CUTS[:count]+(self.geom.delivered_lines,)
            for slot,(lo,hi) in enumerate(zip(cuts,cuts[1:])):
                self.stage_targets[(hi+24+22)//23]=(slot,lo,hi)
        self.positioned=self.scanning=False
        self.targets={(y+4814)//23+1:(i,y) for i,y in enumerate((305,5680,11053,16420,21790,27170)[:count],1)}
    def render(self):
        while True:
            item=self.pending.get()
            if item is None:return
            i,y,buf=item
            if i=='archive':
                try:
                    archive_complete_rgb(self.archive_path,buf,self.geom)
                    self.archived=True
                    print('Negative master secured:',self.archive_path,flush=True)
                except Exception as exc:
                    print('Background master unavailable:',exc,flush=True)
                finally:del item,buf
                continue
            try:
                if job_cancel_requested(self.seq):continue
                image=rgb_thumbnail(buf,y,self.film)
                if not job_cancel_requested(self.seq):
                    self.preview(image,i)
                    print(f'Preview {i} at {time.monotonic()-self.started:.2f}s',flush=True)
            except Exception as exc:print('Preview unavailable:',exc,flush=True)
            finally:del item,buf
    def capture(self,scanner):
        import threading
        self.started=time.monotonic()
        worker=threading.Thread(target=self.render,name='OpenFilm previews',daemon=True)
        worker.start()
        try:
            result=scanner.scan(frame=1,dpi=3600,ir=False,overscan_mm=self.margin)
        finally:
            self.pending.put(None);worker.join()
        print(f'RGB acquisition including park: {time.monotonic()-self.started:.2f}s',flush=True)
        return result
    def phase(self,run,ph,*args,**kw):
        if ph.name=='position':
            target=int.from_bytes(kw['feedl_hi']+kw['feedl_mid']+kw['feedl_lo'],'big')
            if self.positioned or target!=self.geom.feedl:raise EngineRefusal('Unexpected positioning request')
            self.positioned=True
        if ph.name!='scan':return run(ph,*args,**kw)
        lines=int.from_bytes(kw['lines_hi']+kw['lines_lo'],'big')
        if self.scanning or not self.positioned or lines!=self.geom.wire_lines+8 or kw.get('chunk_sink') is not None:
            raise EngineRefusal('Unexpected RGB scan request')
        self.scanning=True
        buffers=[]
        report=getattr(getattr(self.seq,'wait_control',None),'progress',None)
        last=-1
        def receive(buf):
            nonlocal last
            buffers.append(buf)
            if report:
                pct=min(100,len(buffers)*100//self.geom.chunks)
                if pct!=last:
                    last=pct
                    report(f'Sensor sweep {pct}%. Waiting for normal park and eject.')
            target=self.stage_targets.get(len(buffers))
            if target and not job_cancel_requested(self.seq):
                slot,lo,hi=target
                # Queue references to immutable chunks only. Never wait on
                # image conversion or file I/O in the USB reader.
                try:self.stage_frame(slot,lo,hi,tuple(buffers[lo//23:]))
                except Exception as exc:
                    self.stage_targets.clear()
                    print('Background export deferred:',exc,flush=True)
            if len(buffers) in self.targets and self.preview and not job_cancel_requested(self.seq):
                i,y=self.targets[len(buffers)]
                self.pending.put((i,y,tuple(buffers)))
        run(ph,*args,chunk_sink=receive,**kw)
        if report:report('Sweep complete. Waiting for scanner to park.')
        if self.archive_path is not None:
            self.pending.put(('archive',0,tuple(buffers)))
            print('Sensor read complete. Waiting for scanner to park.',flush=True)
        return buffers

def rgb_export(path,mod,seq,stream,output,base,film,gamma,rotate,ready=None):
    import tifffile, numpy as np
    _,ac,_=strip_modules(mod)
    try:arr=tifffile.memmap(path,mode='r')
    except ValueError:arr=tifffile.imread(path)
    if arr.shape!=(stream.geom.delivered_lines,3762,3) or arr.dtype!=np.uint16:
        raise ValueError('Unexpected RGB master. Original TIFF retained.')
    n=len(stream.targets)
    cuts=RGB_CUTS[:n]+(len(arr),)
    found={}
    spans={}
    for i in range(n):
        if ready is not None:
            if i not in ready:continue
        elif job_cancel_requested(seq):return
        a,b=RGB_EDGES[i]
        for channel,band in [('red',.5),('green',.5),('green',.85),('blue',.5)]:
            try:cov=ac.measure_coverage(arr[cuts[i]:cuts[i+1]],dpi=3600,channel=channel,band=band)
            except (ValueError,RuntimeError) as exc:
                print(f'Frame {i+1}: {exc}',flush=True);continue
            if not cov.verified:continue
            x,y=cuts[i]+cov.leading_line,cuts[i]+cov.trailing_line
            if 4900<=y-x<=5250 and max(abs(x-a),abs(y-b))<=115:
                spans[i]=y-x
                found[i]=(x+y-a-b)/2
                print(f'Frame {i+1}: measured {channel} {band}, edges {x:.1f} to {y:.1f}',flush=True)
                break
    failures=[]
    for i in range(n):
        if ready is not None:
            if i not in ready:continue
        elif job_cancel_requested(seq):return
        try:
            shift=found.get(i)
            if shift is None:
                shift=float(np.interp(i,list(found),list(found.values()))) if found else 0
                print(f'ESTIMATED CROP {i+1}: check image. Used holder spacing.',flush=True)
            y=round(sum(RGB_EDGES[i])/2+shift)-2400
            if y<cuts[i] or y+4800>cuts[i+1]:raise ValueError('Crop outside slot')
            if getattr(save_numbered,'full_frame',False):
                # Retain the opening and a little surrounding film. Never cross slots.
                center=y+2400
                half=round(spans.get(i,5102)/2)+24
                lo=max(cuts[i],center-half)
                hi=min(cuts[i+1],center+half+1)
                crop=arr[lo:hi]
                save_numbered(crop,output,base,film=film,gamma=gamma,rotate=rotate,
                    keep_negative=False,center=center-lo,span=spans.get(i),slot=i)
                continue
            crop=fixed_crop(arr[y:y+4800])[0]
            save_numbered(crop,output,base,film=film,gamma=gamma,rotate=rotate,keep_negative=False)
        except Exception as exc:
            print(f'Frame {i+1} export failed: {exc}',flush=True)
            failures.append(str(i+1))
    if failures:raise RuntimeError('Export failed for slots '+', '.join(failures)+'. Master retained. See Activity.')

def gui_plan(mod,job,a):
    import shutil
    count,film=job
    validate_base(a.base)
    if count not in range(1,7) or film not in ('color','bw') or a.dpi not in PROFILES or (a.clean and (film=='bw' or a.format=='TIFF (Original Negative)')):
        raise ValueError('Unsupported settings')
    if a.dpi==3600 and not a.clean:
        geom,_=rgb_geometry(mod,count)
        single_output_preflight(a.output,a.base)
        plan=None
        raw=geom.delivered_lines*3762*6
    else:
        plan=strip_preflight(mod,count,a.output,film,a.dpi)
        raw=plan[1]*plan[2]*6
    required=raw+512*1024**2+count*round(5600*a.dpi/3600)*round(3800*a.dpi/3600)*(
        (6 if 'TIFF' in a.format else 0)+(5 if 'JPEG' in a.format else 0))
    if shutil.disk_usage(a.output).free<required:raise ValueError(f'Allow {required/2**30:.2f} GiB free in output folder')
    return plan

def gui_job(mod,seq,job,a,warm,preview):
    count,film=job
    seq.empty_slots=set()
    if film=='bw' and a.clean:raise EngineRefusal('B&W dust removal is disabled')
    if a.dpi==3600 and not a.clean:
        stream=RGBStream(mod,seq,count,film,preview)
        stem=Path(a.work_dir)/'visible-master'
        return run_engine(mod,seq,'scan',stem,film=film,gamma=a.gamma,rotate=0,
            output=a.output,base=a.base,warm=warm,stream=stream)
    return run_strip(mod,seq,count,a.output,a.base,dpi=a.dpi,film=film,gamma=a.gamma,rotate=0,
                     clean=a.clean,keep_negative=False,debug_files=False,warm=warm,plan=a.live_plan)


def startup_phase(phase, mod, last_success, now):
    """Change only a copied pacing interval, never shared tables or poll deadlines."""
    from dataclasses import replace
    if (last_success is None or not 0 <= now-last_success <= 180
            or phase is not getattr(mod.tables,'PREP',None)
            or getattr(mod.device,'_PACE_CAP',None)!=2.0
            or len(phase.ops)!=39):
        return phase
    op=phase.ops[17]
    if (op.kind,op.dt,op.bm,op.br,op.wv,op.wi,op.length,op.resp,op.dur)!=(
            'poll',2.0761,192,4,0x018e,0x0122,2,b'\xe8\x55',0.0031):
        return phase
    ops=list(phase.ops)
    ops[17]=replace(op,dt=1.0)
    return replace(phase,ops=ops)


def run_engine(mod,seq,mode,stem,*,film="color",gamma=2.2,rotate=0,keep_negative=False,debug_files=False,output=None,base="Scan",warm=False,ask=input,rgb_sizes=None,stream=None):
    if not warm:verify_handoff(seq)
    transport=EngineTransport(seq.dev)
    if getattr(seq,'wait_control',None) is not None:transport.cancel_probe=lambda:job_cancel_requested(seq)
    # No new USB connection, no POSIX lock, and no synthetic safety state.
    # UsbIo wraps the adapter in the original upstream GuardedDevice.
    io=mod.usbio.UsbIo(transport,readonly=False)
    timing_start=None
    class Scanner(mod.device.Scanner):
        def cold_init(self):
            raise EngineRefusal('Upstream cold-init is forbidden after v12 load')
        def _park(self,t,ir=False):
            started=time.monotonic()
            transport.probe_phase='park'
            try:
                return super()._park(t,ir=ir)
            finally:
                print(f'Park elapsed: {time.monotonic()-started:.2f}s',flush=True)
        def _run_phase(self,phase,*args,**kwargs):
            transport.probe_phase=phase.name
            print('Engine phase:',phase.name,flush=True)
            now=time.monotonic()
            if phase.name=='prep':
                previous=getattr(getattr(seq,'wait_control',None),'last_rgb_success',None)
                trial=warm and mode=='scan' and stream is not None and film=='color' and not job_cancel_requested(seq)
                selected=startup_phase(phase,mod,previous,now) if trial else phase
                print('1.0 startup:', 'baseline (standard timing)' if selected is phase else 'repeat (1.00s pause)',flush=True)
                phase=selected
            if stream is not None and phase.name in ('position','scan'):
                if timing_start is not None:
                    print(f'1.0 preparation to {phase.name}: {now-timing_start:.3f}s',flush=True)
                return stream.phase(super()._run_phase,phase,*args,**kwargs)
            result=super()._run_phase(phase,*args,**kwargs)
            if phase.name in ('open','load','prep','afe_base') or phase.name.startswith('cal_'):
                print(f'1.0 {phase.name} elapsed: {time.monotonic()-now:.3f}s',flush=True)
            return result
    scanner=Scanner(io)
    # Use a real register read to arm the actual upstream session; do not
    # set _prepared_for_scan, _loaded_this_session, or cold_init_done by hand.
    if mod.safety.verify_start_state(io)!=mod.safety.StartState.IDLE:
        raise EngineRefusal('Upstream did not classify the real state as idle')
    if warm and not warm_load(mod,seq,scanner,transport,len(stream.targets) if stream else (len(rgb_sizes) if rgb_sizes else 1),ask=ask,film=film):return False
    if mode=='scan' and cancel_loaded_job(mod,seq,scanner,transport):return True
    scanner.cal_wait_scanstop='enforce'
    scanner.recalibrate=True
    seq.stage='upstream prepare'
    try:
        print('Preparing 3600 DPI visible-only profile through upstream initialize().',flush=True)
        timing_start=time.monotonic()
        scanner.initialize(dpi=3600,ir=False,prep=True)
        transport.stage='acquisition'
        if rgb_sizes:
            return rgb_batch(mod,scanner,transport,seq,rgb_sizes,output,base,film,gamma,rotate,keep_negative)
        if mode=='calibrate':
            seq.stage='upstream full calibration'
            # Upstream's own entire plain-calibration algorithm; not a
            # separate replay and not a bypass of _operation/GuardedDevice.
            with scanner._operation('calibration'):
                cal=scanner._plain_calibration()
                if not cal.cal_data or transport.bytes_in<=0:
                    raise RuntimeError('Calibration returned no measurements')
                # Check both hardware stop bits with the upstream documented
                # gate (including its final armed gate, if still pending).
                if getattr(scanner,'_scanstop_armed',None) is not None:
                    scanner._cal_wait_scan_stop()
                for wi in (0x0022,0x0122):
                    d=bytes(io.dev.ctrl_transfer(0xc0,4,0x018e,wi,2))
                    if len(d)!=2 or d[1]!=0x55 or d[0]&1:
                        raise RuntimeError(f'Calibration end not idle: {wi:04x}={d.hex()}')
            mod.np.savez_compressed(str(stem)+'.cal.npz',**cal.cal_data)
            print('FULL CALIBRATION OK. Gain:',cal.gain_codes,'Offset:',cal.offset_codes,flush=True)
        else:
            seq.stage='upstream scan frame 1'
            # The driver owns calibration, position, acquisition and park.
            path=Path(str(stem)+'.tif')
            if stream:stream.archive_path=path
            try:
                raw,width=stream.capture(scanner) if stream else scanner.scan(frame=1,dpi=3600,ir=False)
            except Exception as exc:
                if stream and stream.archived:
                    print('Hardware error after sensor read:',repr(exc),flush=True)
                    print('Full negative retained:',path,flush=True)
                    saved=False
                    if not job_cancel_requested(seq):
                        try:
                            rgb_export(path,mod,seq,stream,output,base,film,gamma,rotate)
                            saved=not job_cancel_requested(seq)
                        except Exception as err:
                            print('Offline export failed:',repr(err),flush=True)
                    note='Check output and retained master.' if saved else 'Master retained in job folder.'
                    raise EngineRefusal('Scanner failed after capture. No eject sent. '+note+' Power cycle once stationary. See Activity.') from exc
                raise
            if width!=mod.tables.IMAGE_WIDTH or not raw or len(raw)%(width*6):
                raise RuntimeError(f'Unexpected image geometry: width={width}, bytes={len(raw)}')
            if debug_files:
                raw_path=Path(str(stem)+'.rgb16le')
                with raw_path.open('xb') as f:f.write(raw)
            if not stream or not stream.archived:
                arr=mod.image.align_channels(mod.image.assemble(raw,width),dpi=3600)
                mod.image.write_tiff16(arr,path,dpi=3600)
                del arr
            print('NEGATIVE MASTER SAVED:',path,flush=True)
            del raw
            if debug_files and scanner.last_cal_data:
                mod.np.savez_compressed(str(stem)+'.cal.npz',**scanner.last_cal_data)
            if debug_files and scanner.last_diag:
                Path(str(stem)+'.scan.json').write_text(json.dumps(scanner.last_diag,indent=2,default=str),encoding='utf8')
            # Eject immediately after successful scan/park, before image
            # processing. A failed eject must not cause loss of the scan.
            eject_error=None
            seq.stage='normal post-scan eject'
            report=getattr(getattr(seq,'wait_control',None),'progress',None)
            if report:report('Ejecting holder.')
            try:eject_after_scan(mod,scanner,transport)
            except Exception as exc:
                eject_error=exc
                print(f'EJECT NOT VERIFIED: {exc}. No retry. Image will still be saved.',flush=True)
            if report and eject_error is None:report('Eject verified. Checking completed files.')
            export_started=time.monotonic()
            seq.stage='positive image export'
            if not job_cancel_requested(seq):
                if stream:
                    rgb_export(path,mod,seq,stream,output,base,film,gamma,rotate)
                else:
                    save_single_numbered(path,output,base,film=film,gamma=gamma,rotate=rotate,keep_negative=keep_negative)
            if job_cancel_requested(seq):
                if eject_error is not None:
                    raise EngineRefusal(f'Cancelled; master retained, eject not verified: {eject_error}') from eject_error
                ready=getattr(save_numbered,'completed_slots',lambda:set())() if stream else set()
                if ready:
                    print('Checking completed slots after Cancel:',sorted(i+1 for i in ready),flush=True)
                    rgb_export(path,mod,seq,stream,output,base,film,gamma,rotate,ready=ready)
                print('Cancelled after normal eject. No further conversion.',flush=True)
            print(f'Post-eject export elapsed: {time.monotonic()-export_started:.2f}s',flush=True)
            if not debug_files:
                path.unlink()
                print('Temporary scan master removed.',flush=True)
            if eject_error is not None:
                seq.stage='normal post-scan eject';raise EngineRefusal(f'Image saved; eject not verified: {eject_error}') from eject_error
        print('Live sensor/image bytes:',transport.bytes_in,flush=True)
        if mode=='calibrate':print('No further motion requested after calibration-only test.',flush=True)
        else:
            seq.stage='strip complete';seq.verified_strip_eject=True
        return True
    finally:
        # This diagnostic never issues an eject after scan/calibration failure.
        # Do not call UsbIo.close(): it tries pyusb.dispose_resources on this
        # native handle, which is already managed by the caller. Close any
        # trace recorder only if configured; trace is disabled below.
        report={'stage':seq.stage,'bulk_in_bytes':transport.bytes_in,'bulk_in_calls':transport.read_count,
                'session':scanner.session_report()}
        if debug_files or sys.exc_info()[0] is not None:
            Path(str(stem)+'.engine.json').write_text(json.dumps(report,indent=2,default=str),encoding='utf8')

# Strip acquisition: one upstream sweep, no custom motor tables. On a successful
# park, reuse the v21 normal eject before any image processing.
# Sensor-to-display transform is a transpose: sensor x is displayed y.
# The v23 samples have a narrow white/dark strip along displayed top.
# Compared with the old centered 4950x3300 crop, trim 75 pixels from
# each displayed side, 90 from the top and 10 from the bottom.
# Use native pixels, no interpolation. Keep the previously validated aperture.
FIXED_LONG,FIXED_SHORT=4800,3200
CROP_TOP_BIAS=40

def validate_base(base):
    if not isinstance(base,str) or not base or len(base)>100 or base.strip()!=base or base.endswith('.') or any(ord(c)<32 or c in '<>:"/\\|?*' for c in base):
        raise ValueError('Base must be a plain Windows filename prefix (no path, trailing spaces/dots, or reserved characters).')
    if re.fullmatch(r'(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?',base):
        raise ValueError('Reserved Windows filename prefix')
    return base

def next_number(directory,base):
    validate_base(base)
    # Match only this exact base, including when another base ends in digits.
    rx=re.compile(re.escape(base)+r'_(\d+)\.(?:jpe?g|tiff?)$',re.I)
    numbers=[int(m.group(1)) for p in Path(directory).iterdir() if (m:=rx.fullmatch(p.name))]
    return max(numbers,default=0)+1

def fixed_crop(arr,ir=None,*,long=FIXED_LONG,short=FIXED_SHORT):
    """Center inside the verified aperture at native pixel scale, not resize."""
    h,w=arr.shape[:2]
    if h<long or w<short:raise ValueError(f'Verified aperture too small for {long}x{short}: {h}x{w}; preserving raw.')
    y=(h-long)//2;x=(w-short)//2
    if (long,short)==(FIXED_LONG,FIXED_SHORT):
        # Bias the crop away from the upper edge; clamp to the aperture.
        x=min(w-short,x+CROP_TOP_BIAS)
    out=arr[y:y+long,x:x+short]
    return out, None if ir is None else ir[y:y+long,x:x+short]

def parse_rotations(value):
    """One counterclockwise angle per selected frame; no scene auto-rotation."""
    import argparse
    try:
        vals=tuple(int(v.strip()) % 360 for v in value.split(','))
        if not vals or any(v not in (0,90,180,270) for v in vals):raise ValueError
    except (ValueError,AttributeError):
        raise argparse.ArgumentTypeError('Use comma-separated multiples of 90, e.g. 90,0,0,270')
    return vals


def frame_rotation(rotate,k,count):
    if isinstance(rotate,tuple):
        if len(rotate)!=count:raise ValueError('One rotation per selected frame is required')
        return rotate[k-1]
    return rotate


def strip_modules(mod):
    from of135i import sweep, aperture_crop, holder
    for m in (sweep,aperture_crop,holder):
        if not Path(m.__file__).resolve().is_relative_to((ROOT/'driver').resolve()):raise EngineRefusal('Unexpected strip module path')
    return sweep,aperture_crop,holder

# Stock v0.2.11 profiles. Each extended sweep must match the exact
# unmodified geometry for its DPI and slot count.
PROFILES={
    600:(876,6519,{5:(9016,92,55275),6:(10780,110,65859)}),
    1200:(1752,6555,{5:(17904,373,54891),6:(21504,448,65691)}),
    2400:(5256,6543,{5:(35776,2236,54843),6:(42928,2683,65571)}),
    3600:(5184,6538,{5:(53648,3353,54827),6:(64384,4024,65563)}),
    7200:(10512,6539,{5:(107288,13411,54823),6:(128752,16094,65555)})}

def check_long_sweep(mod,count,dpi=3600):
    sweep,_,holder=strip_modules(mod)
    if dpi not in PROFILES or count not in (5,6) or sweep.SWEEP_MAX_APERTURES_VERIFIED!=4:
        raise EngineRefusal('Unexpected sweep range or driver version')
    width,feedl,expected=PROFILES[dpi]
    t=mod.device.dual_tables(dpi)
    g,lines=mod.device.Scanner._sweep_geometry(t,1,count,holder.OVERSCAN_MM,0.0)
    if ((lines,g.chunks,round(g.end_hwdpi))!=expected[count]
        or g.feedl!=feedl or t.DPI!=dpi or t.IMAGE_WIDTH!=width
        or lines!=g.chunks*t.LINES_PER_CHUNK or lines*t.IMAGE_WIDTH*6!=g.chunks*t.IMAGE_CHUNK_LEN
        or (g.first,g.last)!=(1,count) or set(g.predicted_edges)!=set(range(1,count+1))
        or min(g.leading_margin_mm,g.trailing_margin_mm)<0.7):
        raise EngineRefusal('Unrecognized dual sweep geometry')
    holder.check_feedl(g.feedl)
    holder.check_feedl(round(g.end_hwdpi))
    return sweep

def acquire_dual_strip(mod,scanner,count,sink,dpi=3600):
    if 1<=count<=4:
        return scanner.sweep(1,count,dpi=dpi,ir=True,sink=sink)
    sweep=check_long_sweep(mod,count,dpi)
    if scanner.position_offset_mm!=0.0:
        raise EngineRefusal('Long sweep requires the stock position offset')
    # Only the mutex-owning scanner worker issues sweeps. Keep the public
    # sweep entry point and all its session, geometry and park checks.
    previous=sweep.SWEEP_MAX_APERTURES_VERIFIED
    try:
        sweep.SWEEP_MAX_APERTURES_VERIFIED=count
        return scanner.sweep(1,count,dpi=dpi,ir=True,sink=sink)
    finally:
        sweep.SWEEP_MAX_APERTURES_VERIFIED=previous

def strip_profile(sweep,mm,film,dpi=3600):
    # Dual sweeps alternate IR (even rows) and visible RGB (odd rows).
    if film=='bw':return sweep.visible_profile(mm[1::2],dpi=dpi)
    return sweep.ir_profile(mm,dpi=dpi)

def strip_preflight(mod,count,output,film='color',dpi=3600):
    if dpi not in PROFILES:raise EngineRefusal('Unsupported resolution')
    if film not in ('bw','color'):raise EngineRefusal('Invalid film type')
    if film=='bw':
        sw,ac,_=strip_modules(mod)
        inspect.signature(sw.visible_profile).bind(None,dpi=dpi)
        inspect.signature(ac.measure_coverage).bind(None,dpi=dpi)
        print('B&W strip: dual acquisition, visible frame detection and grayscale output. Dust removal off.',flush=True)
    import shutil
    sweep,ac,holder=strip_modules(mod)
    if count in (5,6):
        check_long_sweep(mod,count,dpi)
        print(f'Experimental single sweep, slots 1-{count}. Use expendable film. Cut power on scraping, a stall or unfamiliar motion.',flush=True)
    elif not 1<=count<=min(4,sweep.SWEEP_MAX_APERTURES_VERIFIED):raise EngineRefusal('Unsupported continuous range; no scanner access')
    inspect.signature(mod.device.Scanner.sweep).bind(object(),1,count,dpi=dpi,sink=lambda data:None,ir=True)
    t=mod.device.dual_tables(dpi)
    geom,lines=mod.device.Scanner._sweep_geometry(t,1,count,holder.OVERSCAN_MM,0.0)
    if t.DPI!=dpi or (t.IMAGE_WIDTH,geom.feedl)!=PROFILES[dpi][:2] or lines!=geom.chunks*t.LINES_PER_CHUNK:
        raise EngineRefusal('Unexpected scanner profile')
    holder.check_feedl(round(geom.end_hwdpi))
    if lines<=0 or lines>0xffffff:raise EngineRefusal('Invalid sweep length')
    for phase in (t.PREP,t.AFE_BASE):
        for op in phase.ops:
            if op.kind=='bo' or (op.kind=='cw' and op.wv==0x0083 and mod.safety.has_execute_pulse(op.data)):
                raise EngineRefusal('Unexpected motion/upload in dual preparation')
    for fn,args,kw in ((sweep.open_raw,('path',t.IMAGE_WIDTH),{}),(sweep.ir_profile,(None,),{'dpi':dpi}), (sweep.find_windows,(None,geom),{'dpi':dpi}), (sweep.window_bytes,(None,None),{}),(mod.image.split_ir,(b'',),{'width':t.IMAGE_WIDTH,'dpi':dpi}), (ac.measure_coverage_dual,(None,None),{'dpi':dpi}), (ac.crop_to_aperture,(None,None),{'dpi':dpi}), (mod.image.remove_dust,(None,None),{})):
        inspect.signature(fn).bind(*args,**kw)
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    # Allow for the full interleaved raw stream, intermediate writes, and JPEGs.
    needed=lines*t.IMAGE_WIDTH*6+(3 if dpi==7200 else 1)*1024**3
    if shutil.disk_usage(output).free<needed:raise EngineRefusal(f'Need at least {needed/1024**3:.2f} GiB free in {output}')
    print(f'STRIP PREFLIGHT: {dpi} DPI, {count} contiguous slots, {lines} wire lines, width {t.IMAGE_WIDTH}. Output: {output.resolve()}',flush=True)
    return geom,lines,t.IMAGE_WIDTH

def save_numbered(arr,output,base,*,gamma,rotate,keep_negative,film="color",dpi=3600,negative=None):
    import tifffile
    output=Path(output)
    # A collision between directory enumeration and creation is safe: the
    # renderer uses exclusive final file creation. Re-enumerate and retry only
    # on FileExistsError, never overwrite a JPEG or TIFF.
    while True:
        n=next_number(output,base)
        dest=output/f'{base}_{n:04d}.jpg'
        try:render_jpeg(arr,dest,film=film,gamma=gamma,rotate=rotate,dpi=dpi)
        except FileExistsError:continue
        break
    if keep_negative:
        neg=dest.with_suffix('.tif')
        # Never overwrite an independently created TIFF, either.
        with neg.open('xb') as f:tifffile.imwrite(f,arr,photometric='rgb',resolution=(dpi,dpi),resolutionunit='INCH')
    return dest

def single_output_preflight(output,base):
    """Check output before USB access. Original aligned TIFF is temporary."""
    import shutil
    validate_base(base)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=True)
    if not output.is_dir():raise ValueError('Output must be a directory')
    # Temporary scan master is on ROOT; final output may be on another volume.
    for directory in (ROOT,output):
        if shutil.disk_usage(directory).free<512*1024**2:
            raise EngineRefusal(f'Need at least 512 MiB free in {directory}')
    print(f'SINGLE OUTPUT: {output}; next number {next_number(output,base):04d}',flush=True)
    return output


def single_crop(arr,aperture_crop):
    """Use measured aperture if verified; otherwise report a conservative fallback.
    Never resample or crop a verified aperture smaller than the fixed target.
    """
    cov=aperture_crop.measure_coverage(arr,dpi=3600)
    if cov.verified:
        arr=aperture_crop.crop_to_aperture(arr,cov,dpi=3600)
        print('Single aperture crop verified:',cov.reason,flush=True)
    else:
        print('WARNING: aperture measurement unverified; applying fixed crop to aligned overscan:',cov.reason,flush=True)
    return fixed_crop(arr)[0]


def save_single_numbered(source,output,base,*,film,gamma,rotate,keep_negative):
    """Output only; never access the scanner. Source remains on any error."""
    import tifffile
    from of135i import aperture_crop
    if not Path(aperture_crop.__file__).resolve().is_relative_to((ROOT/'driver').resolve()):
        raise EngineRefusal('Unexpected aperture module path')
    arr=tifffile.imread(source)
    if arr.dtype.kind!='u' or arr.dtype.itemsize!=2 or arr.ndim!=3 or arr.shape[2]!=3:
        raise ValueError(f'Expected aligned RGB16 TIFF, got {arr.shape} {arr.dtype}')
    cropped=single_crop(arr,aperture_crop)
    print(f'Single frame: converting {film} negative and saving numbered JPEG',flush=True)
    return save_numbered(cropped,output,base,film=film,gamma=gamma,rotate=rotate,keep_negative=keep_negative)


def profile_crop(visible,ir,dpi):
    if dpi==3600:return fixed_crop(visible,ir)
    across=3600 if dpi==2400 else dpi
    long=round(FIXED_LONG*dpi/3600)
    short=round(FIXED_SHORT*across/3600)
    h,w=visible.shape[:2]
    if h<long or w<short:raise ValueError(f'Insufficient aperture for {dpi} DPI crop')
    y=(h-long)//2
    x=min(w-short,(w-short)//2+round(CROP_TOP_BIAS*across/3600))
    def crop(arr):
        if arr is None:return None
        arr=arr[y:y+long,x:x+short]
        if across==dpi:return arr
        # 2400 profile samples at 3600 across the sensor. Reduce the
        # across axis in linear 16-bit space before rotating to display.
        from PIL import Image
        import numpy as np
        def resize_one(plane):
            return np.asarray(Image.fromarray(np.ascontiguousarray(plane)).resize(
                (round(FIXED_SHORT*dpi/3600),long),Image.Resampling.LANCZOS))
        return resize_one(arr) if arr.ndim==2 else np.stack([resize_one(arr[:,:,c]) for c in range(3)],axis=2)
    return crop(visible),crop(ir)

def archive_window(visible,ir,dpi):
    # Match the RGB sensor field across profiles. Exclude unrelated bed margins.
    import numpy as np
    from PIL import Image
    across=3600 if dpi==2400 else dpi
    h,w=visible.shape[:2]
    if h<round(4800*dpi/3600) or w<round(3200*across/3600):
        raise ValueError('Insufficient aperture for selected resolution')
    width=min(w,round(3762*across/3600))
    left=(w-width)//2
    def field(a):
        if a is None:return None
        a=a[:,left:left+width]
        if across==dpi:return a
        # Same square-pixel conversion as v51 for the mixed-pitch 2400 profile.
        def reduce(p):
            im=Image.fromarray(np.ascontiguousarray(p,dtype=np.float32))
            return np.rint(np.clip(np.asarray(im.resize((round(width*dpi/across),h),
                Image.Resampling.LANCZOS)),0,65535)).astype(np.uint16)
        return reduce(a) if a.ndim==2 else np.stack([reduce(a[...,c]) for c in range(3)],axis=2)
    return field(visible),field(ir)

def export_window(mod,sweep,ac,mm,width,win,k,count,output,base,*,gamma,rotate,clean,keep_negative,live=None,film="color",dpi=3600,force_export=False):
    started=time.monotonic()
    print(f'Processing aperture {k}/{count}: wire lines {win.wire_start}–{win.wire_end}; decoding RGB/IR',flush=True)
    view=sweep.window_bytes(mm,win)
    try:
        if film=='bw' and clean:raise EngineRefusal('B&W dust removal is disabled')
        shift=mod.image.align_shift(dpi)
        # Slice out visible lines, align directly into one array. No 7200 DPI
        # full-frame RGB rolls and no IR image allocation unless required.
        src=mm[win.wire_start+1:win.wire_end:2]
        n=len(src)-2*shift
        visible=mod.np.empty((n,width,3),dtype=src.dtype)
        for ch,start in enumerate((2*shift,shift,0)):
            visible[:,:,ch]=src[start:start+n,:,ch]
        ir=None
        print(f"Frame {k}/{count}: locating crop boundaries",flush=True)
        cov=ac.measure_coverage(visible,dpi=dpi)
        if film=='color' and (clean or not cov.verified):
            _,ir=mod.image.split_ir(view,width=width,dpi=dpi)
            if shift:ir=ir[shift:-shift]
            cov=ac.measure_coverage_dual(visible,ir,dpi=dpi)
        if not cov.verified:
            for channel,band in [('green',.5),('green',.85),('blue',.5)]:
                alt=ac.measure_coverage(visible,dpi=dpi,channel=channel,band=band)
                if alt.verified and 34*dpi/25.4 < alt.trailing_line-alt.leading_line < 37.5*dpi/25.4:
                    cov=alt
                    break
        full=getattr(save_numbered,'full_frame',False)
        located=True
        if not cov.verified:
            # At the last opening the sweep may end just beyond the measured
            # picture. Require the entire fixed crop plus 0.5 mm on each side.
            lpm=dpi/25.4
            if not (film=='bw' and k==count and win.located_by=='edges'
                    and win.wire_end==mm.shape[0] and cov.reason.startswith('trailing margin below')
                    and cov.leading_line is not None and cov.trailing_line is not None
                    and cov.leading_margin_mm>=0.15 and cov.trailing_margin_mm>=-0.05
                    and 35.0*lpm<=cov.trailing_line-cov.leading_line<=37.0*lpm
                    and min(len(visible)-1,cov.trailing_line)-cov.leading_line>=round(FIXED_LONG*dpi/3600)+lpm):
                if live is not None:raise ValueError(cov.reason)
                located=False
                print(f'ESTIMATED CROP {k}: using window center. Check image. {cov.reason}',flush=True)
        elif not ac.film_presence(visible,cov,dpi=dpi).present:
            print(f'Frame {k}: apparently empty, saving requested slot.',flush=True)
        framing={}
        if located:
            if full:
                import math
                margin=round(.17*dpi/25.4)
                lo=max(0,math.floor(cov.leading_line)-margin)
                hi=min(len(visible),math.ceil(cov.trailing_line)+margin+1)
                framing=dict(center=round((cov.leading_line+cov.trailing_line)/2)-lo,
                             span=cov.trailing_line-cov.leading_line)
                visible=visible[lo:hi]
                if ir is not None:ir=ir[lo:hi]
            else:
                visible=ac.crop_to_aperture(visible,cov,dpi=dpi)
                if ir is not None:ir=ac.crop_to_aperture(ir,cov,dpi=dpi)
        visible,ir=(archive_window if full else profile_crop)(visible,ir,dpi)
        if full:
            framing['dual_sensor'] = True
            if live is not None and dpi==7200:framing['live_scan']=True
        negative=visible
        if clean:
            from openfilm.infrared import clean as correct_dust
            print(f'Frame {k}/{count}: infrared dust correction',flush=True)
            visible=correct_dust(visible,ir)
        print(f'Frame {k}/{count}: converting and saving image',flush=True)
        angle=frame_rotation(rotate,k,count)
        print(f'Frame {k}/{count}: crop {visible.shape[0]} x {visible.shape[1]} native pixels',flush=True)
        if angle:print(f'Frame {k}/{count}: rotate {angle} degrees CCW',flush=True)
        if live is not None:live.saving=True
        path=save_numbered(visible,output,base,negative=negative,dpi=dpi,film=film,gamma=gamma,rotate=angle,keep_negative=keep_negative,**framing)
        print(f'Frame {k}/{count}: saved in {time.monotonic()-started:.1f}s',flush=True)
        del visible,ir
    finally:view.release()
    return path


def same_window(old,new,film,dpi=3600):
    if old==new:return True
    # The median strip offset changes when more edge runs arrive. Only
    # pitch estimates may move; the JPEG already passed local edge checks.
    return (film=='bw' and new is not None and old.aperture==new.aperture
            and old.located_by=='pitch'
            and max(abs(old.wire_start-new.wire_start),
                    abs(old.wire_end-new.wire_end))<=2*round(0.35*dpi/25.4))

class LiveStrip:
    """One reader, ordered RGB/IR windows. Only flushed byte counts cross threads."""
    def __init__(self,mod,seq,plan,raw,count,output,base,**opts):
        import queue, threading
        dpi=opts.get("dpi",3600)
        self.geom,self.lines,self.width=plan
        self.done={}
        self.saving=False
        self.failure=None
        self.pending=queue.SimpleQueue()
        self.archive_path=None
        self.archived=False
        self.stop=threading.Event()
        self.thresholds=[]
        for k in range(1,count):
            # Include overscan, channel alignment and extra context beyond the edge.
            end=self.geom.predicted_edges[k][1]+2.0*self.geom.lines_per_mm
            self.thresholds.append((int(end+1)*12*self.width,k))
        def consume():
            try:
                sweep,ac,_=strip_modules(mod)
                while True:
                    item=self.pending.get()
                    if item is None or self.stop.is_set() or job_cancel_requested(seq):return
                    k,size=item
                    # Map only whole pairs in the flushed prefix, even if the file grows.
                    rows=2*(size//(12*self.width))
                    mm=mod.np.memmap(raw,dtype='<u2',mode='r',shape=(rows,self.width,3))
                    prefix=types.SimpleNamespace(first=1,last=k,predicted_edges=self.geom.predicted_edges)
                    result=sweep.find_windows(strip_profile(sweep,mm,opts.get("film","color"),dpi),prefix,dpi=dpi)
                    film=opts.get('film','color')
                    if (not result.resolved or abs(result.offset_mm)>1.0
                        or any(not same_window(w,result.windows.get(i),film,dpi) for i,(w,_) in self.done.items())):
                        print(f'Frame {k}: retrying with more data ({result.reason}, offset {result.offset_mm})',flush=True)
                        del mm
                        continue
                    # Retry a deferred frame before publishing later JPEGs in sequence.
                    for i in range(len(self.done)+1,k+1):
                        win=result.windows.get(i)
                        if not win or win.wire_end>=rows or (win.located_by!='edges' and
                                not (film=='bw' and win.located_by=='pitch' and result.assigned)):
                            print(f'Frame {i}: waiting for a complete window',flush=True)
                            break
                        if self.stop.is_set() or job_cancel_requested(seq):return
                        print(f'Frame {i}/{count}: live processing by {win.located_by} at {rows}/{self.lines} wire lines',flush=True)
                        try:
                            path=export_window(mod,sweep,ac,mm,self.width,win,i,count,output,base,live=self,**opts)
                        except (RuntimeError,ValueError) as exc:
                            if self.saving:raise
                            print(f'Frame {i}: retrying local verification later: {exc}',flush=True)
                            break
                        self.done[i]=(win,path)
                        self.saving=False
                    del mm
            except Exception as error:
                # Safe to retry only before any output operation for this frame.
                if not self.saving:
                    print('Live decode deferred until full sweep:',error,flush=True)
                    return
                self.failure=str(error)
                print('Live processing stopped:',error,flush=True)
        self.thread=threading.Thread(target=consume,name='OpenFilm JPEG')
        self.thread.start()

    def advance(self,f):
        if self.thresholds and f.tell()>=self.thresholds[0][0]:
            f.flush()
            while self.thresholds and f.tell()>=self.thresholds[0][0]:
                _,k=self.thresholds.pop(0)
                self.pending.put((k,f.tell()))

    def finish(self,abort=False):
        if abort:self.stop.set()
        self.pending.put(None)
        self.thread.join()


def process_strip(mod,raw_path,width,geom,count,output,base,*,gamma,rotate,clean,keep_negative,cancel_check=None,completed=None,film="color",only_frame=None,dpi=3600,empty_slots=None):
    sweep,ac,_=strip_modules(mod)
    mm=sweep.open_raw(raw_path,width)
    try:
        profile=strip_profile(sweep,mm,film,dpi)
        res=sweep.find_windows(profile,geom,dpi=dpi)
        print('Aperture resolution:',json.dumps(res.to_dict(),default=str),flush=True)
        windows=dict(res.windows) if res.resolved else {}
        failures=[]
        paths=[]
        for k in range(1,count+1):
            if only_frame is not None and k!=only_frame:continue
            if cancel_check is not None and cancel_check():break
            if completed and k in completed:
                previous,path=completed[k]
                if path is not None:
                    paths.append(path)
                    if not same_window(previous,windows.get(k),film,dpi):
                        print(f'ESTIMATED CROP {k}: check live output against holder position.',flush=True)
                    continue
            win=windows.get(k)
            if win is None:
                start,end=geom.predicted_edges[k]
                extra=round(.75*dpi/25.4)+mod.image.align_shift(dpi)
                win=sweep.SweepWindow(k,max(0,2*(round(start)-extra)),min(len(mm),2*(round(end)+extra)),'pitch')
            try:
                path=export_window(mod,sweep,ac,mm,width,win,k,count,output,base,force_export=True,
                                  gamma=gamma,rotate=rotate,clean=clean,keep_negative=keep_negative,film=film,dpi=dpi)
                paths.append(path)
            except Exception as exc:
                print(f'Frame {k} failed: {exc}',flush=True)
                failures.append(str(k))
        if failures:raise RuntimeError('Export failed for slots '+', '.join(failures)+'. Raw retained. See Activity.')
        return paths
    finally:
        # Windows will not unlink a mapped file. No frame views escape this
        # function; release the memmap after the frame loop.
        del mm

def recover_strip(mod,raw_path,count,output,base,*,gamma,rotate,clean,keep_negative,film="color",only_frame=None,dpi=3600):
    """Offline only: validate a completed RGB+IR sweep and export.
    This method never opens a scanner or alters/deletes the source raw file.
    """
    raw=Path(raw_path).resolve(strict=True)
    if not raw.is_file():raise ValueError('Select the retained sweep.rgb16le file')
    sweep,ac,holder=strip_modules(mod)
    if not 1<=count<=6:
        raise ValueError('Unsupported sweep range')
    t=mod.device.dual_tables(dpi)
    geom,lines=mod.device.Scanner._sweep_geometry(t,1,count,holder.OVERSCAN_MM,0.0)
    expected=lines*t.IMAGE_WIDTH*6
    if raw.stat().st_size!=expected:
        raise ValueError(f'Raw length {raw.stat().st_size:,} differs from required {expected:,} bytes for {count} frames; no output')
    output=Path(output);output.mkdir(parents=True,exist_ok=True)
    validate_base(base)
    print(f'OFFLINE RECOVERY: {raw} ({expected:,} bytes), {count} frames; no scanner access.',flush=True)
    paths=process_strip(mod,raw,t.IMAGE_WIDTH,geom,count,output,base,only_frame=only_frame,dpi=dpi,film=film,gamma=gamma,rotate=rotate,clean=clean,keep_negative=keep_negative)
    print(f'RECOVERY COMPLETE: {len(paths)} JPEGs. Original raw scan preserved.',flush=True)
    return paths


def warm_preflight(mod):
    from of135i import tables_load
    for fn in ('check_start_state','is_magazine_present','load_magazine'):
        inspect.signature(getattr(mod.device.Scanner,fn)).bind(object())
    if not callable(getattr(mod.device,'load_status_matches',None)):
        raise EngineRefusal('Missing upstream LOAD completion predicate')
    # OPEN is not allowed to move anything. The actual transport additionally
    # blocks unexpected motor execute/bulk writes while preparing.
    for op in tables_load.OPEN.ops:
        if op.kind=='bo' or (op.kind=='cw' and op.wv==0x0083 and mod.safety.has_execute_pulse(op.data)):
            raise EngineRefusal('Unexpected motion/upload in warm OPEN; no scanner access')
    print('Warm next-strip API and no-motion OPEN profile verified.',flush=True)


def warm_read(transport,wv,wi):
    data=bytes(transport.ctrl_transfer(0xc0,4,wv,wi,2,timeout=2000))
    if len(data)!=2 or data[1]!=0x55:raise EngineRefusal('Invalid warm preflight response')
    return data


def scanner_utilities():
    """Best effort publisher check. Never terminate processes or log a task list."""
    import os, subprocess
    if os.name!='nt':return False
    try:
        ps=os.path.join(os.environ['SystemRoot'],'System32','WindowsPowerShell','v1.0','powershell.exe')
        script=("$ErrorActionPreference='SilentlyContinue'; "
                "Get-Process -Name '*scan*','SilverFast*' | Where-Object { "
                "$_.Company -like '*Hamrick*' -or $_.ProcessName -like 'QuickScanPlus*' "
                "-or $_.ProcessName -like 'SilverFast*' } | ForEach-Object { 'found' }")
        r=subprocess.run([ps,'-NoProfile','-NonInteractive','-Command',script],
                         capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW,timeout=3)
        return b'found' in r.stdout
    except Exception:return False


def wait_for_release(mod,seq,transport,deadline,*,startup=False):
    """No writes. Never load a tray that may already have moved."""
    print('Tray detected. Waiting for it to stop. Do not pull it.',flush=True)
    stable=empty=0
    last=None
    notified=False
    while seq.clock()<deadline:
        holder_wait_check(seq)
        state=warm_read(transport,0x008e,0x0122)
        status=warm_read(transport,0x018e,0x0122)
        if state!=bytes.fromhex('2255'):
            raise EngineRefusal('Scanner changed during tray wait. No load sent.')
        if status!=last:
            print('Tray recovery sample:',state.hex(),status.hex(),flush=True)
            last=status
        b=status[0]&0xfb
        if b not in (0xd0,0xd1,0xd8,0xd9,0xe0,0xe8,0xf0,0xf1,0xf8,0xf9):
            raise EngineRefusal('Unknown tray status '+status.hex()+'. No load sent.')
        parked=mod.device.park_complete_status_matches(status)
        if (parked and not b&8) or (startup and status==bytes.fromhex('d055')):
            secondary=warm_read(transport,0x018e,0x0022)
            empty=empty+1 if secondary[0] in (0x70,0xf0,0xe0) else 0
            if empty>=6:
                holder_wait_check(seq)
                print('Tray clear. Waiting for a fresh insertion.',flush=True)
                return
        else:empty=0
        stable=stable+1 if b==0xd8 or (parked and b&8) else 0
        if stable>=6 and not notified:
            notified=True
            secondary=warm_read(transport,0x018e,0x0022)
            print('Tray independent movement, secondary:',secondary.hex(),flush=True)
            print('Tray detected. Remove if loose. If latched, press physical Eject once idle. This scan will wait.',flush=True)
        seq.sleep(.15)
    holder_wait_check(seq)
    if getattr(seq,'wait_control',None) is not None:raise HolderWaitCancelled()
    raise EngineRefusal('Tray moved independently. No load sent.')


def wait_warm_presence(mod,seq,transport,*,present,seconds=120):
    """One read-only wait for ordinary insertion, motion, and user release."""
    deadline=seq.clock()+seconds
    stable=0
    last=None
    busy_since=None
    while seq.clock()<deadline:
        holder_wait_check(seq)
        state=warm_read(transport,0x008e,0x0122)
        status=warm_read(transport,0x018e,0x0122)
        if state!=bytes.fromhex('2255'):
            raise EngineRefusal(f'Unexpected warm idle state {state.hex()}/{status.hex()}. No load sent.')
        b=status[0]&0xfb
        if b in (0xd8,0xd9,0xd1,0xd0,0xf1,0xf9):
            if b in (0xd9,0xf9) and present:
                # A brief busy sample can clear without any tray travel.
                if busy_since is None:busy_since=seq.clock()
                if seq.clock()-busy_since<1:
                    stable=0
                    seq.sleep(.075)
                    continue
            wait_for_release(mod,seq,transport,deadline)
            if not present:return
            print('Insert holder again. Scan is still active.',flush=True)
            stable=0
            last=None
            busy_since=None
            continue
        busy_since=None
        if not mod.device.park_complete_status_matches(status) or status[0]&1:
            raise EngineRefusal(f'Unexpected warm idle state {state.hex()}/{status.hex()}. No load sent.')
        observed=bool(status[0]&8)
        if observed!=last:
            print(f'  Holder sensor: {"present" if observed else "clear"} ({status.hex()})',flush=True)
            last=observed
        stable=stable+1 if observed==present else 0
        if stable>=(5 if present else 3):
            holder_wait_check(seq)
            print(f'HOLDER {"INSERTION" if present else "REMOVAL"} VERIFIED: {status.hex()} ({stable} samples).',flush=True)
            return
        seq.sleep(.15)
    holder_wait_check(seq)
    raise EngineRefusal('Holder wait expired. No load sent.')


def parked_empty(mod, sig):
    """Narrow, live alternate entry. Never interpret the handshake byte alone."""
    state,status,secondary,chip=sig
    return (state==b'\x22\x55' and status in (b'\xe0\x55',b'\xf0\x55')
            and mod.device.park_complete_status_matches(status)
            and secondary==b'\x70\x55' and chip in (b'\x00',b'\x01'))

def initial_holder_check(mod,seq,sig,control):
    """Handle a tray already present before a verified empty start."""
    deadline=seq.clock()+120
    reported=False
    while seq.clock()<deadline:
        state,status,secondary,chip=sig
        if len(status)!=2 or status[1]!=0x55:return sig
        if state==bytes.fromhex('2255') and status[0]&0xfb in (0xd8,0xd9,0xd1,0xf1,0xf9):
            wait_for_release(mod,seq,EngineTransport(seq.dev),deadline,startup=True)
        elif ((state==bytes.fromhex('0055') and status[0]==0x48) or
              (state==bytes.fromhex('2255') and status[0]&0xfb in (0xe8,0xf8))):
            if not reported:
                print('Tray detected before startup. Remove only if loose. If latched, use physical Eject once idle. Scan will wait.',flush=True)
                reported=True
            seq.sleep(.2)
        else:return sig
        control.check()
        sig=live_sample(seq)
    raise HolderWaitCancelled()


def live_sample(seq):
    return (seq.get(4,0x008e,0x0122,2),seq.get(4,0x018e,0x0122,2),
            seq.get(4,0x018e,0x0022,2),seq.get(12,0x008a,0x26fe,1))


def verify_parked_empty(mod,seq,first,*,scan=False):
    if seq.stage!='preflight' or seq.pulses or seq.insertion_verified or seq.finished:
        raise EngineRefusal('Live parked check requires a fresh connection.')
    if not parked_empty(mod,first):raise EngineRefusal('Not a parked empty scanner.')
    seq.dev.set_configuration()
    good=0
    deadline=seq.clock()+120
    while good<5:
        if seq.clock()>=deadline:raise HolderWaitCancelled()
        if good:seq.sleep(.15)
        holder_wait_check(seq)
        sig=live_sample(seq)
        state,status,secondary,chip=sig
        print(f'Live parked sample {good+1}:', '/'.join(v.hex() for v in sig),flush=True)
        if scan and state==first[0] and len(status)==2 and status[1]==0x55:
            if status[0]&0xfb in (0xd8,0xd9,0xd1,0xf1,0xf9):
                wait_for_release(mod,seq,EngineTransport(seq.dev),deadline)
                good=0
                continue
            # The empty start was witnessed. The presence bit may change
            # before the UI paints the prompt. Verify it separately below.
            status=bytes([status[0]&~8,0x55])
        if not parked_empty(mod,(state,status,secondary,chip)) or chip!=first[3]:
            raise EngineRefusal('Scanner changed during parked check. No load sent.')
        good+=1
    seq.stage='live parked wait'
    print('Parked scanner verified. No reset or writes.',flush=True)


def warm_entry(seq):
    return (seq.stage=='live parked wait' or
            (seq.stage=='strip complete' and getattr(seq,'verified_strip_eject',False)))

def warm_load(mod,seq,scanner,transport,count,ask=input,film="color"):
    """Require a verified eject or a stable live parked check, then a fresh insertion."""
    if not warm_entry(seq):
        raise EngineRefusal('No verified starting point for warm load')
    prior=seq.stage
    seq.verified_strip_eject=False
    seq.stage='warm strip change'
    try:
        if prior!='live parked wait':
            print('Remove holder completely; waiting for removal (Ctrl+C to stop).',flush=True)
            wait_warm_presence(mod,seq,transport,present=False)
        print(f'Insert holder with {count} {film} negative(s) in slots 1-{count}, loosely to normal stop. Scan will start automatically.',flush=True)
        wait_warm_presence(mod,seq,transport,present=True)
        if not scanner.is_magazine_present():
            raise EngineRefusal('Warm insertion not verified; no writes or motion')
        holder_wait_commit(seq)
    except HolderWaitCancelled:
        # Polling alone never upgrades a live start into a completed eject.
        seq.stage=prior;seq.verified_strip_eject=(prior=='strip complete')
        raise
    def read(wv,wi):return warm_read(transport,wv,wi)
    # Documented upstream next-strip flow. OPEN is configuration only;
    # the existing transport refuses any unexpected execute during OPEN.
    seq.stage='warm upstream OPEN';transport.stage='preparation'
    scanner.check_start_state()
    if scanner.session.state is not mod.safety.SessionState.ARMED:
        raise EngineRefusal('Upstream session not idle; no writes')
    scanner.initialize(prep=False)
    seq.stage='warm upstream LOAD';transport.stage='acquisition'
    before=transport.execute_count
    transport.execute_limit=before+2
    # OPEN programs the loader registers. The pre-OPEN parked class
    # no longer applies. Insertion was established before configuration.
    state=read(0x008e,0x0122)
    status=read(0x018e,0x0122)
    print(f'After OPEN: {state.hex()}/{status.hex()}',flush=True)
    if state!=bytes.fromhex('2255') or (status[0]&0xfb) not in (0xd8,0xe0,0xe8,0xf0,0xf8):
        raise EngineRefusal('Scanner busy or unknown after configuration. No feed sent.')
    scanner.load_magazine()
    if transport.execute_count-before!=2:
        raise EngineRefusal('Warm LOAD did not issue exactly two verified movements; no scan')
    state=read(0x008e,0x0122);status=read(0x018e,0x0122)
    secondary=read(0x018e,0x0022)
    print(f'Warm loaded checkpoint: state={state.hex()} status={status.hex()} secondary={secondary.hex()}',flush=True)
    if state!=b'\x22\x55' or not mod.device.load_status_matches(status,b'\xd8\x55'):
        raise EngineRefusal('Warm loaded state not verified; no scan')
    print('WARM LOAD VERIFIED: beginning scan automatically.',flush=True)
    transport.execute_limit=None
    transport.stage='preparation'
    return True


def run_strip(mod,seq,count,output,base,*,gamma,rotate,clean,keep_negative,debug_files,warm=False,ask=input,plan=None,film="color",dpi=3600):
    if dpi not in PROFILES:raise EngineRefusal("Invalid DPI")
    if film not in ('bw','color') or (film=='bw' and clean):
        raise EngineRefusal('Invalid strip film or dust correction settings')
    import tempfile,shutil
    if not warm:verify_handoff(seq)
    transport=EngineTransport(seq.dev)
    if getattr(seq,'wait_control',None) is not None:transport.cancel_probe=lambda:job_cancel_requested(seq)
    io=mod.usbio.UsbIo(transport,readonly=False)
    class Scanner(mod.device.Scanner):
        def cold_init(self):raise EngineRefusal('Upstream cold-init forbidden after v12 load')
        def _run_phase(self,phase,*args,**kwargs):
            transport.probe_phase=phase.name
            print('Engine phase:',phase.name,flush=True)
            return super()._run_phase(phase,*args,**kwargs)
    scanner=Scanner(io)
    if mod.safety.verify_start_state(io)!=mod.safety.StartState.IDLE:raise EngineRefusal('Upstream did not classify actual state as idle')
    if warm and not warm_load(mod,seq,scanner,transport,count,ask=ask,film=film):return False
    if cancel_loaded_job(mod,seq,scanner,transport):return True
    scanner.cal_wait_scanstop='enforce';scanner.recalibrate=True
    output=Path(output).resolve()
    work=Path(tempfile.mkdtemp(prefix='.openfilm-sweep-',dir=output))
    raw=work/'sweep.rgb16le'
    print('Temporary sweep workspace (retained on error):',work,flush=True)
    live=None
    try:
        t_start=time.perf_counter()
        seq.stage='upstream dual prepare';scanner.initialize(dpi=dpi,ir=True,prep=True)
        t_prepared=time.perf_counter()
        transport.stage='acquisition';seq.stage='upstream continuous sweep'
        if dpi==7200:
            print('7200 DPI: capturing the strip. Previews and image processing follow the eject attempt.',flush=True)
        elif plan is not None:
            live=LiveStrip(mod,seq,plan,raw,count,output,base,dpi=dpi,film=film,gamma=gamma,rotate=rotate,
                           clean=clean,keep_negative=keep_negative)
        with raw.open('xb') as f:
            timing=None
            def sink(data):
                nonlocal timing
                if dpi==7200:
                    if timing is None:
                        timing=transport.timing=ReadTiming()
                    entered=time.perf_counter()
                if f.write(data)!=len(data):raise IOError('Short disk write')
                if live:live.advance(f)
                if timing is not None:
                    timing.write=max(timing.write,time.perf_counter()-entered)
            try:
                width,meta=acquire_dual_strip(mod,scanner,count,sink,dpi)
            finally:
                transport.timing=None
                if timing is not None and timing.n:timing.sample(time.perf_counter())
        t_acquired=time.perf_counter()
        scan_bytes=raw.stat().st_size
        print(f'SWEEP ACQUISITION COMPLETE: {scan_bytes:,} bytes.',flush=True)
        scan_time=t_acquired-t_prepared
        print(f'TIMING: preparation {t_prepared-t_start:.2f}s; sweep (including positioning/calibration performed in sweep) {scan_time:.2f}s; effective rate {scan_bytes/max(scan_time,1e-9)/1e6:.2f} MB/s',flush=True)
        eject_error=None;seq.stage='normal post-sweep eject'
        try:eject_after_scan(mod,scanner,transport,dpi)
        except Exception as e:
            eject_error=e;print('EJECT NOT VERIFIED; images will still be processed:',e,flush=True)
        t_ejected=time.perf_counter()
        if live:live.finish()
        if timing is not None:timing.report()
        if job_cancel_requested(seq):
            shutil.rmtree(work)
            if eject_error is not None:
                raise EngineRefusal(f'Cancelled; eject not verified: {eject_error}') from eject_error
            seq.stage='strip complete';seq.verified_strip_eject=True
            print('Cancelled after normal eject; skipping image export.',flush=True)
            return True
        seq.stage='sweep validation and output'
        if meta.get('alternating') is not True or meta.get('dpi')!=dpi or meta.get('width')!=width or raw.stat().st_size!=meta['wire_lines']*width*6:
            raise RuntimeError('Unexpected sweep metadata or byte count; raw retained')
        geom=meta['geometry']
        if (geom.first,geom.last)!=(1,count):raise RuntimeError('Unexpected aperture range; raw retained')
        (work/'scan.json').write_text(json.dumps(scanner.last_diag,default=str,indent=2),encoding='utf8')
        options={'cancel_check':lambda:job_cancel_requested(seq)} if getattr(seq,'wait_control',None) is not None else {}
        if dpi==7200 and plan is not None:
            expected_geom,expected_lines,expected_width=plan
            if (width!=expected_width or meta['wire_lines']!=expected_lines
                    or geom.predicted_edges!=expected_geom.predicted_edges):
                raise RuntimeError('Actual sweep differs from requested geometry; raw retained')
            print(f'Confirmed slots 1-{count}: {expected_lines} wire lines. Starting deferred image export.',flush=True)
        if live:
            if width!=live.width or meta['wire_lines']!=live.lines or geom.predicted_edges!=live.geom.predicted_edges:
                raise RuntimeError('Actual sweep differs from requested geometry; inspect published images, raw retained')
            print(f'Confirmed slots 1-{count}: {live.lines} wire lines, {sum(p is not None for _,p in live.done.values())} live exports.',flush=True)
            if live.failure:raise RuntimeError('Live export failed; raw retained: '+live.failure)
            options['completed']=live.done
        seq.empty_slots=set()
        options['empty_slots']=seq.empty_slots
        paths=process_strip(mod,raw,width,geom,count,output,base,dpi=dpi,film=film,gamma=gamma,rotate=rotate,clean=clean,keep_negative=keep_negative,**options)
        if seq.empty_slots:print('Skipped apparently empty slots:',sorted(seq.empty_slots),flush=True)
        t_processed=time.perf_counter()
        print(f'COMPLETE: {len(paths)} individual frames saved at {dpi} DPI.',flush=True)
        print(f'TIMING: eject attempt {t_ejected-t_acquired:.2f}s; image processing {t_processed-t_ejected:.2f}s; total after load {t_processed-t_start:.2f}s; {count} frames.',flush=True)
        if eject_error is not None:
            raise EngineRefusal(f'Images saved; eject not verified: {eject_error}')
        if not debug_files:shutil.rmtree(work)
        seq.stage='strip complete';seq.verified_strip_eject=True
        return True
    except BaseException:
        if live:live.finish(abort=True)
        print('Retained diagnostic workspace:',work,flush=True)
        raise

def strip_self_test():
    import tempfile
    import numpy as np
    from PIL import Image
    with tempfile.TemporaryDirectory() as d:
        root=Path(d)
        (root/'Wedding_0001.jpg').write_bytes(b'KEEP')
        (root/'wedding_0010.JPG').write_bytes(b'KEEP2')
        (root/'Wedding_0012.tif').write_bytes(b'KEEP3')
        assert next_number(root,'Wedding')==13
        arr=np.broadcast_to(np.linspace(1000,50000,60,dtype=np.uint16)[:,None,None],(60,42,3)).copy()
        crop,ir=fixed_crop(arr,arr[...,0],long=54,short=36)
        assert crop.shape==(54,36,3) and ir.shape==(54,36)
        assert np.array_equal(crop[...,0],ir)
        p=save_numbered(crop,root,'Wedding',gamma=2.2,rotate=0,keep_negative=False)
        assert p.name=='Wedding_0013.jpg'
        with Image.open(p) as im:assert im.size==(54,36)
        p=save_numbered(crop,root,'Wedding',gamma=2.2,rotate=90,keep_negative=False)
        assert p.name=='Wedding_0014.jpg'
        with Image.open(p) as im:assert im.size==(36,54)
        assert (root/'Wedding_0001.jpg').read_bytes()==b'KEEP'
        assert (root/'wedding_0010.JPG').read_bytes()==b'KEEP2'
        assert (root/'Wedding_0012.tif').read_bytes()==b'KEEP3'
        try:fixed_crop(arr,long=100,short=36)
        except ValueError:pass
        else:raise AssertionError('undersized crop accepted')
        for bad in ('../Wedding','CON','Wedding/',' Wedding'):
            try:validate_base(bad)
            except ValueError:pass
            else:raise AssertionError('unsafe prefix accepted')
    # Verify production crop offsets against v23 geometry, with x coordinates
    # increasing along the displayed top-to-bottom axis. No full-size allocation.
    raw=np.broadcast_to(np.arange(3500,dtype=np.uint16)[None,:,None],(5100,3500,3))
    vis,ir=fixed_crop(raw,raw[...,0])
    assert vis.shape==(4800,3200,3) and ir.shape==(4800,3200)
    assert int(vis[0,0,0])==190 and int(vis[-1,-1,0])==3389
    assert np.array_equal(vis[...,0],ir)
    assert frame_rotation(parse_rotations('90,0,0,-90'),4,4)==270
    assert frame_rotation(180,2,4)==180
    try:frame_rotation((90,0),1,4)
    except ValueError:pass
    else:raise AssertionError('Incorrect rotation count accepted')
    # Check that an asymmetric marker reaches the expected edge after the
    # exact sensor-to-display transform, then the per-frame CCW rotation.
    marker=np.zeros((6,4),dtype=np.uint8);marker[5,1]=1
    display=np.rot90(marker,3)[:,::-1]
    assert np.argwhere(display==1).tolist()==[[1,5]]
    assert np.argwhere(np.rot90(display,1)==1).tolist()==[[0,1]]
    print('PASS: native 4800x3200 crop, top bias, RGB/IR alignment, per-frame angles and display orientation.')
    print('PASS: fixed-size crop, portrait rotation, highest existing index, no-overwrite JPEG, prefix and undersized crop validation.')

    # Check the orchestration, including the failed-eject and incomplete
    # scan branches, without pretending the mocked scanner validates USB.
    from types import SimpleNamespace as N
    originals={k:globals()[k] for k in ('verify_handoff','eject_after_scan','process_strip')}
    try:
        for scenario in ('success','eject-error','scan-error','short-raw'):
            calls=[]
            class FakeScanner:
                def __init__(self,io): self.last_diag={}
                def initialize(self,**kw):
                    assert kw=={'dpi':3600,'ir':True,'prep':True};calls.append('initialize')
                def sweep(self,first,last,**kw):
                    assert (first,last)==(1,4) and kw['dpi']==3600 and kw['ir'] is True
                    calls.append('sweep')
                    if scenario=='scan-error':raise RuntimeError('mock scan failure')
                    kw['sink'](bytes(24 if scenario!='short-raw' else 12))
                    return 2,{'alternating':True,'dpi':3600,'width':2,'wire_lines':2,'geometry':N(first=1,last=4)}
            def fake_eject(*args):
                calls.append('eject')
                if scenario=='eject-error':raise RuntimeError('mock eject failure')
            def fake_process(mod,raw,width,geom,count,output,base,**kw):
                calls.append('process');assert raw.stat().st_size==24 and count==4
                return [output/f'{base}_{i:04d}.jpg' for i in range(1,5)]
            globals().update(verify_handoff=lambda seq:None,eject_after_scan=fake_eject,process_strip=fake_process)
            mod=N(usbio=N(UsbIo=lambda *a,**kw:object()),device=N(Scanner=FakeScanner),safety=N(verify_start_state=lambda io:'idle',StartState=N(IDLE='idle')))
            with tempfile.TemporaryDirectory() as d:
                try:run_strip(mod,N(dev=object(),stage='test'),4,Path(d),'Wedding',gamma=2.2,rotate=0,clean=True,keep_negative=False,debug_files=False)
                except RuntimeError:assert scenario!='success'
                else:assert scenario=='success'
                assert calls==({'success':['initialize','sweep','eject','process'],'eject-error':['initialize','sweep','eject','process'],'scan-error':['initialize','sweep'],'short-raw':['initialize','sweep','eject']}[scenario]),calls
                assert bool(list(Path(d).iterdir()))==(scenario!='success')
    finally:globals().update(originals)
    print('PASS: mocked one-sweep orchestration, eject-before-processing, no eject after acquisition failure, raw preservation on error.')


def bridge_self_test():
    from types import SimpleNamespace as N
    def op(hexdata):return N(kind='cw',br=4,wv=0x0083,wi=0,data=bytes.fromhex(hexdata))
    assert load_geometry([op('02183d003e1a3f220f01'),op('021c3d013e173f420f01')])==[(24,6690),(28,71490)]
    try:load_geometry([op('0f01')])
    except EngineRefusal:pass
    else:raise AssertionError('Unknown geometry accepted')
    class Fake:
        def __init__(self):self.calls=[];self.short=False
        def ctrl_transfer(self,bm,br,wv,wi,p,timeout=None):
            self.calls.append((bm,br,wv,wi,p));return len(p) if bm==0x40 else bytes(p)
        def read(self,ep,n,timeout=None):return bytes(n-int(self.short))
        def write(self,ep,p,timeout=None):self.calls.append(('bulk',ep,p));return len(p)
    f=Fake();t=EngineTransport(f)
    for call in (lambda:t.ctrl_transfer(0x40,4,0x83,0,b'\x0f\x01'),lambda:t.write(2,b'abc')):
        try:call()
        except EngineRefusal:pass
        else:raise AssertionError('Prep unauthorized motion/data upload')
    assert not f.calls
    assert t.ctrl_transfer(0xc0,4,0x8e,0x0122,2)==b'\0\0'
    t.stage='acquisition';assert t.ctrl_transfer(0x40,4,0x83,0,b'\x0f\x01')==2
    assert t.read(0x81,6144)==bytes(6144) and t.bytes_in==6144
    f.short=True
    try:t.read(0x81,6144)
    except RuntimeError:pass
    else:raise AssertionError('Short read accepted')
    assert t.bytes_in==6144
    print('PASS: bridge geometry parser, preparation execute/bulk rejection, native read/write delegation and short-read rejection.')

def output_self_test():
    from types import SimpleNamespace as N
    import tempfile
    import numpy as np
    import tifffile
    from PIL import Image
    # A synthetic orange-masked gradient; left/right brightness reverses.
    with tempfile.TemporaryDirectory() as d:
        root=Path(d);src=root/'negative.tif'
        x=np.linspace(.12,.9,256)
        arr=np.rint(np.broadcast_to(x[None,:,None]*np.array([60000,30000,12000]),(128,256,3))).astype(np.uint16)
        tifffile.imwrite(src,arr,photometric='rgb')
        jpg=negative_to_jpeg(src,film='color')
        with Image.open(jpg) as im:
            px=np.asarray(im).astype(int)
            assert im.size==(128,256) and im.info.get('icc_profile')
            assert abs(int(px[20,60,0])-int(px[20,60,2]))<4
            assert abs(int(px[20,60].mean())-int(px[-20,60].mean()))>100
        assert src.exists()
        negative_to_jpeg(src,root/'bw.jpg',film='bw')
        with Image.open(root/'bw.jpg') as im:
            px=np.asarray(im);assert np.max(np.abs(px[...,0].astype(int)-px[...,1].astype(int)))<=1
    class FakeTransport:
        def __init__(self,status=b'\xe8\x55',regs=(0,1)):
            self.status=status;self.regs=regs;self.execute_count=0
        def ctrl_transfer(self,bm,b,wv,wi,n,timeout=None):
            assert bm==0xc0
            if wv==0x018e:return self.status
            return bytes(({0x0122:0x22,0x3b22:self.regs[0],0x3c22:self.regs[1]}[wi],0x55))
    mod=N(device=N(park_complete_status_matches=lambda d:len(d)==2 and d[1]==0x55 and d[0]&0xe3==0xe0))
    for status,regs,ok in [(b'\xe8\x55',(0,1),True),(b'\xd8\x55',(0,1),False),(b'\xe8\x55',(255,255),False)]:
        t=FakeTransport(status,regs)
        def eject():t.execute_count+=1;t.status=b'\xf8\x55'
        try:eject_after_scan(mod,N(eject=eject),t)
        except EngineRefusal:assert not ok and t.execute_count==0
        else:assert ok and t.execute_count==1
    t=FakeTransport()
    try:eject_after_scan(mod,N(eject=lambda:None),t)
    except EngineRefusal:assert t.execute_count==0
    else:raise AssertionError('Skipped eject treated as success')
    class QuickRemoval(FakeTransport):
        def __init__(self,scenario):
            super().__init__(status=bytes.fromhex('f855'))
            self.scenario=scenario
            self.samples=0
        def ctrl_transfer(self,bm,b,wv,wi,n,timeout=None):
            assert bm==0xc0
            if not self.execute_count:return super().ctrl_transfer(bm,b,wv,wi,n,timeout)
            if wv==0x008a:
                assert n==1 and wi==0x26fe
                return bytes([int(self.scenario=='chip')])
            if wv==0x008e:return bytes.fromhex('0255' if self.scenario=='moving' else '2255')
            if wi==0x0022:return bytes.fromhex('f155' if self.scenario=='secondary' else '7055')
            self.samples+=1
            if self.scenario=='between' and self.samples==1:return bytes.fromhex('f855')
            if self.scenario=='reinsertion' and self.samples==3:return bytes.fromhex('f855')
            if self.scenario=='short' and self.samples==2:return bytes.fromhex('f0')
            return bytes.fromhex('f055')
    for scenario in ('early','between','moving','chip','secondary','reinsertion','short','twice'):
        q=QuickRemoval(scenario)
        def release():q.execute_count+=2 if scenario=='twice' else 1
        try:eject_after_scan(mod,N(eject=release),q)
        except EngineRefusal:assert scenario not in ('early','between'),scenario
        else:assert scenario in ('early','between') and q.samples>=4
        assert q.execute_count==(2 if scenario=='twice' else 1)
    print('PASS: early removal, removal between polls, six invalid cases, no retry.')
    print('PASS: synthetic color/B&W JPEG, orientation dimensions, ICC, inversion; successful park, unsafe park and skipped eject cases.')

def single_self_test():
    import tempfile
    import numpy as np
    from PIL import Image
    from types import SimpleNamespace as N
    # Full-size broadcast gradient with different RGB channel values. B&W
    # must invert the green-channel density, not apply a color mask.
    x=np.linspace(1200,55000,3500,dtype=np.uint16)
    a=np.broadcast_to(np.stack((x//2,x,x//3),axis=-1)[None,:,:],(5100,3500,3))
    good=N(measure_coverage=lambda arr,**kw:N(verified=True,reason='synthetic'),crop_to_aperture=lambda arr,cov,**kw:arr)
    fallback=N(measure_coverage=lambda arr,**kw:N(verified=False,reason='synthetic'))
    crop=single_crop(a,good)
    assert crop.shape==(4800,3200,3)
    assert np.array_equal(crop,single_crop(a,fallback))
    try:single_crop(a[:4700],good)
    except ValueError:pass
    else:raise AssertionError('Undersized single crop accepted')
    with tempfile.TemporaryDirectory() as d:
        root=Path(d);old=root/'BWTest_0002.jpg';old.write_bytes(b'unchanged')
        p=save_numbered(crop,root,'BWTest',film='bw',gamma=2.2,rotate=0,keep_negative=False)
        assert p.name=='BWTest_0003.jpg' and old.read_bytes()==b'unchanged'
        with Image.open(p) as im:
            assert im.size==(4800,3200) and im.info.get('icc_profile')
            pixels=np.asarray(im.resize((120,80)))
            assert np.array_equal(pixels[...,0],pixels[...,1]) and np.array_equal(pixels[...,1],pixels[...,2])
            assert pixels[5].mean()>pixels[-6].mean()+100
        p=save_numbered(crop,root,'BWTest',film='bw',gamma=2.2,rotate=90,keep_negative=False)
        with Image.open(p) as im:assert im.size==(3200,4800)
        assert p.name=='BWTest_0004.jpg'
    print('PASS: full-resolution single B&W fixed crop, fallback, grayscale inversion, portrait rotation, numbering and no-overwrite.')


def warm_self_test():
    from types import SimpleNamespace as N
    import contextlib, io
    armed=object()
    mod=N(device=N(park_complete_status_matches=lambda v:len(v)==2 and v[1]==0x55 and v[0]&0xe3==0xe0,
                   load_status_matches=lambda v,w:len(v)==2 and v[1]==w[1] and v[0]&0xfb==w[0]&0xfb),
          safety=N(SessionState=N(ARMED=armed)))
    scenarios=('ok','open-d8','early-retry','already-out','bounce','settle','late-busy','never-removed','never-inserted','wrong-state','open-busy','open-unknown','stuck','loaded',
               'busy','malformed','missing-holder','no-prior-eject','extra-move','bad-load')
    for scenario in scenarios:
        calls=[]; elapsed=[0.0]
        # Status samples for the read-only gate, then final insertion check.
        sequences={
            'settle':['f055']*4+['f855','d955','d955']+['f855']*4,
            'late-busy':['f055']*3+['f855']*3+['d955']+['f855']*4,
            'stuck':['f055']*3+['f855','d955'],
            'loaded':['f055']*3+['f855','d955','dc55'],
            'early-retry':['f055']*4+['f855','d855']+['d855']*7+['f855']*2+['f055']*6+['f855']*6,
            'ok':['f855']*2+['f055']*3+['f055']*2+['f855']*4,
            'already-out':['f055']*3+['f855']*4,
            'bounce':['f055','f855']+['f055']*3+['f855','f055']+['f855']*4,
            'never-removed':['f855'], 'never-inserted':['f055'],
            'busy':['f155'], 'malformed':['f8']}
        statuses=iter(sequences.get(scenario,sequences['ok'])); last=['f855']
        class Raw:
            def ctrl_transfer(self,bm,br,wv,wi,n,timeout=None):
                if bm==0x40:calls.append('execute');return len(n)
                assert bm==0xc0
                if wv==0x008e:return bytes.fromhex('0055' if scenario=='wrong-state' else '2255')
                if wi==0x0022:return bytes.fromhex('f055')
                if 'load' in calls:return bytes.fromhex('d055' if scenario=='bad-load' else 'dc55')
                if 'open' in calls:
                    return bytes.fromhex({'open-d8':'d855','early-retry':'d855','open-busy':'d955','open-unknown':'a155'}.get(scenario,'f855'))
                last[0]=next(statuses,last[0]);return bytes.fromhex(last[0])
        t=EngineTransport(Raw())
        class Scanner:
            session=N(state=armed)
            def is_magazine_present(self):return scenario!='missing-holder'
            def check_start_state(self):calls.append('check')
            def initialize(self,**kw):assert kw=={'prep':False};calls.append('open')
            def load_magazine(self):
                calls.append('load')
                for i in range(3 if scenario=='extra-move' else 2):t.ctrl_transfer(0x40,4,0x83,0,b'\x0f\x01')
        def sleep(dt):elapsed[0]+=dt
        seq=N(stage='strip complete',verified_strip_eject=scenario!='no-prior-eject',clock=lambda:elapsed[0],sleep=sleep)
        def ask(prompt):raise AssertionError('Automatic load must not prompt for Enter')
        with contextlib.redirect_stdout(io.StringIO()):
            try:r=warm_load(mod,seq,Scanner(),t,2,ask=ask)
            except (EngineRefusal,RuntimeError):assert scenario not in ('ok','open-d8','early-retry','already-out','bounce','settle','late-busy'),scenario
            else:assert scenario in ('ok','open-d8','early-retry','already-out','bounce','settle','late-busy') and r,scenario
        if scenario in ('open-busy','open-unknown'):
            assert 'open' in calls and not t.execute_count and 'load' not in calls
            continue
        if scenario=='early-retry':assert elapsed[0]>3 and calls.count('load')==1
        if scenario not in ('ok','open-d8','early-retry','already-out','bounce','settle','late-busy','extra-move','bad-load'):
            assert 'open' not in calls and not t.execute_count,scenario
        else:assert t.execute_count==2,scenario
        assert not seq.verified_strip_eject
    print('PASS: 20 automatic warm-load cases: removal, insertion, sensor bounce, timeouts, invalid/busy state, missing authorization, and motion budget.')


def observed_feed_self_test():
    from types import SimpleNamespace as N
    armed=object()
    mod=N(device=N(park_complete_status_matches=lambda v:v[0]&0xe3==0xe0,
                   load_status_matches=lambda v,w:v[0]&0xfb==w[0]&0xfb),
          safety=N(SessionState=N(ARMED=armed)))
    for case in ('rc5','fast','dc','between','short','wrong-secondary','lost','cancel','busy','bad-ack','no-traverse'):
        elapsed=[0.]
        def sleep(dt):elapsed[0]+=dt
        def check():
            if case=='cancel' and elapsed[0]>1.1:raise HolderWaitCancelled()
        seq=N(stage='live parked wait',clock=lambda:elapsed[0],sleep=sleep,
              wait_control=N(check=check,commit=lambda:None))
        motion=['d955']*8+['d155']*12+['f155']*2+['d155']*14
        if case=='between':motion+=['d955']
        if case=='short':motion=['d955']
        if case=='busy':motion=['d955']*130
        if case=='bad-ack':motion=['d955','d100']
        if case=='no-traverse':motion=['d955','d155','f155']
        terminal='dc55' if case=='dc' else 'd855'
        values=iter(['f055']*4+([] if case=='fast' else ['f855'])+motion+[terminal]*4)
        class Raw:
            def ctrl_transfer(self,bm,br,wv,wi,n,timeout=None):
                assert bm==0xc0
                if wv==0x008e:return bytes.fromhex('2255')
                if wi==0x0022:return bytes.fromhex('7055' if case=='wrong-secondary' else 'f055')
                return bytes.fromhex(next(values,terminal))
        t=EngineTransport(Raw())
        scanner=N(session=N(state=armed),check_start_state=lambda:None,is_magazine_present=lambda:case!='lost')
        try:ok=warm_load(mod,seq,scanner,t,1)
        except HolderWaitCancelled:assert case!='bad-ack'
        except EngineRefusal as exc:
            assert case!='cancel'
            assert case=='bad-ack',case
        else:raise AssertionError(case)
        assert t.engine_writes==t.execute_count==0
    print('PASS: 11 independent tray movement cases, zero load commands.')


def session_choice(ask=input):
    """One or more independent jobs; no scanner commands in menu."""
    while True:
        print('\n1 = one color frame | B1–B6 = B&W frames | 2–6 = continuous color strip | Q = finish',flush=True)
        choice=ask('Next job: ').strip().lower()
        if choice in ('q','quit'):return None
        if choice=='b':return 1,'bw'
        if choice in ('b1','b2','b3','b4','b5','b6'):return int(choice[1]),'bw'
        if choice in ('1','2','3','4','5','6'):return int(choice),'color'
        print('Choose 1, B, 2, 3, 4, 5, 6 or Q.',flush=True)


def session_preflight(mod,job,output,base,dpi=3600,rgb_only=False):
    count,film=job
    if rgb_only:
        if dpi!=3600:raise EngineRefusal('RGB-only batch requires 3600 DPI')
        single_output_preflight(output,base)
        return rgb_plan(mod,count)
    if count==1 and dpi==3600:single_output_preflight(output,base)
    else:return strip_preflight(mod,count,output,film,dpi)


def session_job(mod,seq,job,a,*,warm,ask=input):
    seq.empty_slots=set()
    count,film=job
    dpi=getattr(a,'dpi',3600)
    rgb_only=getattr(a,'rgb_only',False)
    if rgb_only and (dpi!=3600 or a.clean or a.live_plan!=rgb_plan(mod,count)):
        raise EngineRefusal('Incompatible RGB batch settings')
    if (count==1 and dpi==3600) or rgb_only:
        stem=Path(getattr(a,'work_dir',ROOT))/('native-v54-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
        return run_engine(mod,seq,'scan',stem,film=film,gamma=a.gamma,rotate=a.rotate,
                          keep_negative=a.keep_negative,debug_files=a.debug_files,
                          output=a.output,base=a.base,warm=warm,ask=ask,rgb_sizes=a.live_plan if rgb_only else None)
    return run_strip(mod,seq,count,a.output,a.base,dpi=dpi,film=film,gamma=a.gamma,rotate=a.rotate,
                     clean=a.clean,keep_negative=a.keep_negative,debug_files=a.debug_files,warm=warm,ask=ask,plan=getattr(a,"live_plan",None))


def session_loop(mod,seq,first,a,*,ask=input,preflight=session_preflight,run_job=session_job,initial_warm=False):
    job=first; completed=0
    while job is not None:
        if completed:
            if seq.stage!='strip complete' or not getattr(seq,'verified_strip_eject',False):
                raise EngineRefusal('Previous scan/eject not verified; no next job')
            preflight(mod,job,a.output,a.base)
        print(f'SESSION JOB {completed+1}: {job[0]} {job[1]} frame(s)',flush=True)
        if not run_job(mod,seq,job,a,warm=bool(completed) or initial_warm,ask=ask):break
        completed+=1
        job=session_choice(ask)
    print(f'SESSION COMPLETE: {completed} completed jobs. No further motion requested.',flush=True)
    return completed


def session_self_test():
    from types import SimpleNamespace as N
    import contextlib,io
    a=N(output='unused',base='Session',gamma=2.2,rotate=0,clean=False)
    for fail in (False,True):
        seq=N(stage='load complete',verified_strip_eject=False);calls=[]; choices=iter(['x','2','q'])
        def run(mod,seq,job,a,*,warm,ask):
            calls.append((job,warm))
            seq.stage='strip complete' if not fail else 'error'
            seq.verified_strip_eject=not fail
            return True
        with contextlib.redirect_stdout(io.StringIO()):
            try:n=session_loop(None,seq,(1,'bw'),a,ask=lambda _:next(choices),preflight=lambda *args:None,run_job=run)
            except EngineRefusal:assert fail and len(calls)==1
            else:assert not fail and n==2 and calls==[((1,'bw'),False),((2,'color'),True)]
    with contextlib.redirect_stdout(io.StringIO()):
        assert session_choice(lambda _:'Q') is None
        assert session_choice(lambda _:'B')==(1,'bw')
    print('PASS: mixed-session menu, single-to-strip dispatch, quit, and unverified prior eject rejection.')


# Keep the same receipt name/schema: v29 clean-session receipts are compatible.
from paths import STATE
RESTART_RECEIPT = STATE / '.openfilm-v29-clean-session.json'


def restart_signature(mod,seq,*,closing=False):
    """Read-only. An empty parked signature is necessary, not absolute position proof."""
    state=seq.get(4,0x008e,0x0122,2)
    status=seq.get(4,0x018e,0x0122,2)
    secondary=seq.get(4,0x018e,0x0022,2)
    chip=seq.get(0x0c,0x008a,0x26fe,1)
    if state!=b'\x22\x55' or len(status)!=2 or not mod.device.park_complete_status_matches(status) or status[0]&0x09 or len(secondary)!=2 or secondary[1]!=0x55 or secondary[0]&1 or (chip!=b'\x00' and not (closing and parked_empty(mod,(state,status,secondary,chip)))):
        raise EngineRefusal(f'Not verified empty parked: {state.hex()}/{status.hex()}/{secondary.hex()}/{chip.hex()}')
    # Avoid undocumented configuration snapshot comparisons. The upstream
    # idle predicate and the two data-engine stop bits are the live gates.
    return dict(schema=1,device=getattr(getattr(seq,'dev',None),'scanner_instance',DEVICE),driver='0.2.11',signature=[x.hex() for x in (state,status,secondary,chip)])


def restart_signatures_match(saved, live):
    """Only ignore the documented variable 0x10 bit in the PRIMARY park word.
    Both snapshots must be well formed and agree on all remaining fields.
    No receipt means no authorization; the live parked test is separate.
    """
    try:
        if not isinstance(saved,dict) or not isinstance(live,dict):return False
        a,b=saved['signature'],live['signature']
        if not isinstance(a,list) or not isinstance(b,list) or len(a)!=4 or len(b)!=4:return False
        if {k:v for k,v in saved.items() if k!='signature'}!={k:v for k,v in live.items() if k!='signature'}:return False
        if a[0]!=b[0] or a[2:]!=b[2:]:return False
        x,y=bytes.fromhex(a[1]),bytes.fromhex(b[1])
        return (len(x)==len(y)==2 and x[1]==y[1]==0x55 and
                x[0] in (0xe0,0xf0,0xe4,0xf4) and y[0] in (0xe0,0xf0,0xe4,0xf4) and
                (x[0]^y[0]) in (0,0x10))
    except (KeyError,TypeError,ValueError):return False


def stable_restart_signature(mod,seq,*,closing=False):
    first=restart_signature(mod,seq,closing=closing)
    for _ in range(2):
        seq.sleep(.25)
        if not restart_signatures_match(first,restart_signature(mod,seq,closing=closing)):raise EngineRefusal('Parked restart signature changed during read-only checks')
    return first


def save_restart_receipt(mod,seq,path=RESTART_RECEIPT):
    if seq.stage!='strip complete' or not getattr(seq,'verified_strip_eject',False):
        raise EngineRefusal('No successful scan and eject; restart receipt not saved')
    print('Remove holder completely to finish the session (no Enter required).',flush=True)
    wait_warm_presence(mod,seq,EngineTransport(seq.dev),present=False,seconds=120)
    receipt=stable_restart_signature(mod,seq,closing=True)
    if receipt["signature"][3]=="01":
        print("Parked and empty. Next launch will recheck live status instead of using a receipt.",flush=True)
        return
    # Exclusive create; never overwrite an unexpected receipt.
    with path.open('x',encoding='utf8') as f:
        json.dump(receipt,f);f.flush();os.fsync(f.fileno())
    print('CLEAN SESSION SAVED: next v54 --session can reopen without power cycling.',flush=True)


def consume_restart_receipt(mod,seq,path=RESTART_RECEIPT):
    """Call under WinMutex; consume before any operation that can move hardware."""
    if not path.is_file():return False
    try:
        saved=json.loads(path.read_text(encoding='utf8'))
    except (ValueError,OSError):
        saved=None
    # A crash after here cannot accidentally authorize another restart.
    path.unlink()
    if saved is None:return False
    try:live=stable_restart_signature(mod,seq)
    except EngineRefusal as e:
        print('Restart refused:',e,flush=True);return False
    if not restart_signatures_match(saved,live):
        print(f'Restart refused: saved={saved!r}; live={live!r}. Receipt invalidated; no writes.',flush=True);return False
    # A restarted process has a NEW native handle with ready=False, even
    # though the physical scanner is initialized. Validate the real endpoint
    # inventory via the same read-only IOCTL used on the cold path. Never
    # assign ready=True ourselves or perform a USB reset. If validation fails,
    # the one-use receipt is already consumed and no motion is authorized.
    seq.stage='warm restart endpoint validation'
    seq.dev.set_configuration()
    # Host-side provenance only. Upstream scanner session is still established
    # through live verify_start_state and check_start_state inside warm_load.
    seq.stage='strip complete';seq.verified_strip_eject=True
    print('WARM RESTART VERIFIED: previous clean eject and current empty idle signature match.',flush=True)
    return True


def restart_self_test():
    import tempfile,contextlib,io
    from types import SimpleNamespace as N
    mod=N(device=N(park_complete_status_matches=lambda d:len(d)==2 and d[1]==0x55 and d[0]&0xe3==0xe0))
    class Raw:
        def __init__(self,status='f055',state='2255',secondary='f055'):
            self.status=status;self.state=state;self.secondary=secondary;self.calls=0;self.configured=False
        def set_configuration(self):self.configured=True
        def ctrl_transfer(self,bm,br,wv,wi,n,timeout=None):
            assert bm==0xc0;self.calls+=1
            if br==0x0c:return b'\x00'
            if wv==0x018e:return bytes.fromhex(self.status if wi==0x0122 else self.secondary)
            return bytes.fromhex({0x0122:self.state}.get(wi,'0055'))
    def seq(**kw):return Sequence(Raw(**kw),sleep=lambda _:None)
    with tempfile.TemporaryDirectory() as d,contextlib.redirect_stdout(io.StringIO()):
        path=Path(d)/'receipt.json'; original=restart_signature(mod,seq())
        for kw,ok in (({},True),({'status':'f855'},False),({'status':'f155'},False),({'state':'0055'},False),({'secondary':'f155'},False),({'secondary':'e055'},False),({'status':'e055'},True),({'status':'e455'},False)):
            path.write_text(json.dumps(original));q=seq(**kw)
            assert consume_restart_receipt(mod,q,path)==ok and not path.exists()
            assert bool(getattr(q,'verified_strip_eject',False))==ok
            assert q.dev.configured==ok
        assert not consume_restart_receipt(mod,seq(),path)
        path.write_text('broken');assert not consume_restart_receipt(mod,seq(),path) and not path.exists()
        q=seq();q.stage='strip complete';q.verified_strip_eject=True
        # Mock clock for presence wait, stable empty readings return promptly.
        save_restart_receipt(mod,q,path);assert json.loads(path.read_text())==original
        path.unlink();q.verified_strip_eject=False
        try:save_restart_receipt(mod,q,path)
        except EngineRefusal:pass
        else:raise AssertionError('Unverified eject must not save a receipt')
        assert not path.exists()
        a=N(output='unused',base='Test');calls=[]
        def run(m,q,job,a,*,warm,ask):
            calls.append(warm);q.stage='strip complete';q.verified_strip_eject=True;return True
        assert session_loop(mod,q,(1,'color'),a,ask=lambda _:'q',preflight=lambda *a:None,run_job=run,initial_warm=True)==1 and calls==[True]
    print('PASS: clean-restart receipt, one-use consumption, empty/busy/changed state rejection, clean save, first-job warm dispatch.')


def restart_transport_self_test():
    """Real NativeDevice methods with a fake Windows IOCTL boundary.

    Tests the full receipt -> new handle -> warm load path, including the
    first real outbound control request, not just mocked restart dispatch.
    No hardware is opened and no actual USB commands are sent.
    """
    from types import SimpleNamespace as N
    import tempfile,contextlib,io
    armed=object()
    mod=N(device=N(park_complete_status_matches=lambda d:len(d)==2 and d[1]==0x55 and d[0]&0xe3==0xe0,
                   load_status_matches=lambda v,w:len(v)==2 and v[1]==w[1] and v[0]&0xfb==w[0]&0xfb),
          safety=N(SessionState=N(ARMED=armed)))
    signature=dict(schema=1,device=DEVICE,driver='0.2.11',signature=['2255','f055','f055','00'])
    for scenario in ('valid','bad-pipe','short-inventory','bad-receipt','variable-park','unarmed'):
        native=NativeDevice.__new__(NativeDevice)
        native.ready=False;native.handle=1
        native.counts=dict(control_in=0,control_out=0,bulk_in=0,bulk_out=0,events=0)
        calls=[]; status_reads=[0]; load_pulses=[0]; elapsed=[0.0]
        def ioctl(handle,code,inbuf,insize,outbuf,outsize,returned,overlap,**kwargs):
            assert handle==1
            if code==IOCTL_GET_PIPE_CONFIGURATION:
                calls.append('pipe inventory')
                conf=C.cast(outbuf,C.POINTER(PipeConfiguration)).contents
                conf.NumberOfPipes=3
                for i,(ep,typ,packet) in enumerate(((0x81,2,512),(0x02,2,512),(0x83,3,1))):
                    conf.PipeInfo[i].EndpointAddress=ep;conf.PipeInfo[i].PipeType=typ
                    conf.PipeInfo[i].MaximumPacketSize=packet
                if scenario=='bad-pipe':conf.PipeInfo[0].EndpointAddress=0x84
                returned._obj.value=C.sizeof(conf)-(1 if scenario=='short-inventory' else 0)
                return True
            assert code==IOCTL_SEND_USB_REQUEST
            req=C.cast(inbuf,C.POINTER(IO_BLOCK_EX)).contents
            if req.bmRequestType==0x40:
                assert native.ready and 'pipe inventory' in calls
                data=bytes(outbuf);calls.append(('write',data))
                if data==b'\x0f\x01':load_pulses[0]+=1
                returned._obj.value=0;return True
            assert req.bmRequestType==0xc0
            if req.bRequest==0x0c: data=b'\x00'
            elif req.uOffset==0x008e: data=b'\x22\x55'
            elif req.uIndex==0x0022:data=b'\xf0\x55'
            else:
                assert req.uIndex==0x0122
                status_reads[0]+=1
                data=bytes.fromhex('dc55' if load_pulses[0]==2 else 'f055' if status_reads[0]<=6 else 'f855')
            assert len(data)==outsize
            C.memmove(outbuf,data,len(data));returned._obj.value=len(data);return True
        native.ioctl=ioctl
        def sleep(dt):elapsed[0]+=dt
        seq=Sequence(native,sleep=sleep,clock=lambda:elapsed[0]); t=EngineTransport(native)
        class Scanner:
            session=N(state=armed)
            def is_magazine_present(self):return True
            def check_start_state(self):calls.append('check')
            def initialize(self,**kw):
                assert kw=={'prep':False}
                # Exercise the real NativeDevice control-write guard.
                t.ctrl_transfer(0x40,4,0x83,0,b'\x02\x78')
            def load_magazine(self):
                for _ in range(2):t.ctrl_transfer(0x40,4,0x83,0,b'\x0f\x01')
        with tempfile.TemporaryDirectory() as d,contextlib.redirect_stdout(io.StringIO()):
            receipt=Path(d)/'receipt.json';saved=dict(signature)
            if scenario=='bad-receipt':saved['signature']=['2255','e055','e055','00']
            if scenario=='variable-park':saved['signature']=['2255','e055','f055','00']
            receipt.write_text(json.dumps(saved))
            if scenario=='unarmed':
                try:t.ctrl_transfer(0x40,4,0x83,0,b'\x02\x78')
                except RuntimeError as e:assert 'Write before verified configuration' in str(e)
                else:raise AssertionError('Write guard disabled')
                assert not calls and not native.ready;continue
            try:ok=consume_restart_receipt(mod,seq,receipt)
            except RuntimeError:
                assert scenario in ('bad-pipe','short-inventory')
                assert not native.ready and not getattr(seq,'verified_strip_eject',False)
                assert calls==['pipe inventory'] and native.counts['control_out']==0
            else:
                assert ok==(scenario in ('valid','variable-park'))
                if ok:
                    assert native.ready and native.counts['control_out']==0
                    assert warm_load(mod,seq,Scanner(),t,1)
                    assert calls==['pipe inventory','check',('write',b'\x02\x78'),('write',b'\x0f\x01'),('write',b'\x0f\x01')],calls
                    assert native.counts['control_out']==3 and t.execute_count==2
                else:assert not native.ready and not calls and native.counts['control_out']==0
            assert not receipt.exists()
    print('PASS: fresh native restart handle, real endpoint IOCTL validation and first guarded write; wrong/short inventory and unarmed writes rejected.')


def fast_read_self_test():
    """Real native read method, fake OS completion; never opens hardware."""
    import contextlib, io, random
    rng=random.Random(31)
    for endpoint,size,n in [(0x81,16384,16384),(0x81,16384,12345),(0x81,6144,6144),(0x83,1,1),(0x81,512,0),(0x81,512,513)]:
        native=NativeDevice.__new__(NativeDevice)
        native.ready=True; native.handle=1
        native.counts=dict(control_in=0,control_out=0,bulk_in=0,bulk_out=0,events=0)
        data=rng.randbytes(size)
        def fake_ioctl(handle,code,ib,insize,outbuf,outsize,returned,overlap,**kw):
            assert handle==1 and outsize==size
            assert code==(IOCTL_WAIT_ON_DEVICE_EVENT if endpoint==0x83 else 0)
            C.memmove(outbuf,data,size)
            returned._obj.value=n
            return True
        native.ioctl=fake_ioctl
        with contextlib.redirect_stdout(io.StringIO()):
            if not 0<n<=size:
                try:native.read(endpoint,size)
                except RuntimeError:pass
                else:raise AssertionError('Invalid length accepted')
            else:
                actual=native.read(endpoint,size)
                assert type(actual) is array.array and actual.typecode=='B'
                assert actual.tobytes()==data[:n]
                assert native.counts['events' if endpoint==0x83 else 'bulk_in']==1
    # Engine still rejects short blocks: no change to read contract.
    from types import SimpleNamespace as N
    try:EngineTransport(N(read=lambda *a,**kw:array.array('B',b'abc'))).read(0x81,4)
    except RuntimeError as e:assert 'Short image/calibration block' in str(e)
    else:raise AssertionError('Short engine block accepted')
    print('PASS: exact buffer contents, full and partial reads, interrupt byte, invalid lengths, engine short-block refusal.')


def check_refused_log(path):
    log=path.read_text(encoding='utf8',errors='replace')
    tail=log.rsplit('STRIP PREFLIGHT:',1)[-1]
    required=('600 DPI,','SWEEP ACQUISITION COMPLETE:',
              'Post-scan eject preflight: state=2255 status=f855 3b/3c=(2, 0)',
              'Post-scan park state not verified; no eject requested')
    if not all(x in tail for x in required) or 'EJECT CHECKPOINT OK' in tail:
        raise EngineRefusal('Expected the original 600 DPI scan log with a refused eject. No motion.')
    marker=path.with_name(path.name+'.eject-attempt')
    if marker.exists():raise EngineRefusal('Eject already attempted for this log. No retry.')
    return marker

def recover_parked_600(mod,dev,marker):
    # Never initialize, load or home a scanner from this path.
    class ParkedScanner(mod.device.Scanner):
        def cold_init(self):raise EngineRefusal('Cold startup forbidden in parked recovery')
    seq=Sequence(dev)
    tr=EngineTransport(dev)
    io=mod.usbio.UsbIo(tr,readonly=False)
    scanner=ParkedScanner(io)
    if mod.safety.verify_start_state(io)!=mod.safety.StartState.IDLE:
        raise EngineRefusal('Scanner is not idle. No motion.')
    dev.set_configuration()
    for i in range(5):
        if i:time.sleep(.2)
        sig=(seq.get(4,0x008e,0x0122,2),seq.get(4,0x018e,0x0122,2),
             seq.get(4,0x018e,0x0022,2),seq.get(12,0x008a,0x26fe,1))
        print('Read-only sample:', '/'.join(x.hex() for x in sig),flush=True)
        if tuple(x.hex() for x in sig)!=('2255','f855','f055','00'):
            raise EngineRefusal('State differs from the parked 600 DPI report. No motion.')
        parked_reader(mod,tr,600)
    if not scanner.is_magazine_present() or tr.engine_writes:
        raise EngineRefusal('Cannot verify holder state. No eject.')
    with marker.open('x',encoding='utf8') as f:f.write(datetime.now().isoformat())
    tr.stage='eject';tr.execute_limit=1
    eject_after_scan(mod,scanner,tr,600)
    print('One eject command sent. Confirm physical release. Do not pull against resistance or retry.')

def main():
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    g=p.add_mutually_exclusive_group(required=True)
    for a in ('--self-test','--check-engine','--check-ready','--inspect-state','--calibrate-test','--scan-one'):g.add_argument(a,action='store_true')
    g.add_argument('--eject-600',type=Path,metavar='SCAN_LOG',help='One supervised eject after the v54 post-scan refusal')
    g.add_argument('--convert-only',metavar='TIFF',nargs='+')
    g.add_argument('--session',action='store_true',help='Choose each job interactively; retain the connection between jobs')
    g.add_argument('--scan-strip',type=int,choices=(2,3,4,5,6),metavar='COUNT')
    g.add_argument('--recover-strip',type=int,choices=(1,2,3,4,5,6),metavar='COUNT',help='Export a completed retained sweep without scanner access')
    p.add_argument('--only-frame',type=int,help='Export just this slot during offline recovery')
    p.add_argument('--raw',type=Path,help='Path to retained sweep.rgb16le for offline recovery')
    g.add_argument('--strip-self-test',action='store_true')
    p.add_argument('--repeat',type=int,default=1,help='Number of consecutive strip jobs in this process (1–10); no power-cycle between jobs')
    p.add_argument('--base',default='Scan',help='Sequential JPEG filename prefix for single and strip output')
    p.add_argument('--output',type=Path,default=ROOT/'Scans',help='Destination folder for single and strip output')
    dust=p.add_mutually_exclusive_group()
    dust.add_argument('--clean',action='store_true',help='Opt in to slow infrared dust correction')
    dust.add_argument('--no-clean',action='store_true',help='Skip dust correction (default); dual sweep still acquires IR')
    p.add_argument('--dpi',type=int,choices=tuple(PROFILES),default=3600)
    p.add_argument('--film',choices=('color','bw'),default='color')
    p.add_argument('--gamma',type=float,default=2.2)
    orientation=p.add_mutually_exclusive_group()
    orientation.add_argument('--rotate',type=int,choices=(0,90,180,270),default=0,help='Counterclockwise rotation for all images')
    orientation.add_argument('--rotations',type=parse_rotations,help='Counterclockwise rotations per strip frame, e.g. 90,0,0,270')
    p.add_argument('--keep-negative',action='store_true')
    p.add_argument('--debug-files',action='store_true')
    a=p.parse_args()
    if not 1<=a.repeat<=10 or (a.repeat!=1 and not a.scan_strip):p.error('--repeat requires --scan-strip and a count from 1 to 10')
    if not 0.5 <= a.gamma <= 4.0:p.error('--gamma must be between 0.5 and 4')
    if a.rotations is not None:
        count=a.scan_strip or a.recover_strip
        if count is None or len(a.rotations)!=count:p.error('--rotations requires a strip scan/recovery and exactly one angle per frame')
        a.rotate=a.rotations
    if a.dpi!=3600 and a.scan_one:
        a.scan_strip=1
        a.scan_one=False
    if a.dpi!=3600 and not (a.scan_strip or a.recover_strip):p.error('--dpi applies to scans and recovery')
    if a.film=='bw' and a.clean:p.error('B&W dust removal is disabled')
    if a.only_frame is not None and (not a.recover_strip or not 1<=a.only_frame<=a.recover_strip):
        p.error('--only-frame requires a slot within --recover-strip')
    if a.recover_strip:
        if a.raw is None:p.error('--recover-strip requires --raw')
        validate_base(a.base)
        recover_strip(upstream_modules(),a.raw,a.recover_strip,a.output,a.base,only_frame=a.only_frame,dpi=a.dpi,film=a.film,gamma=a.gamma,rotate=a.rotate,clean=a.clean,keep_negative=a.keep_negative)
        return 0
    if a.raw is not None:p.error('--raw requires --recover-strip')
    if a.convert_only:
        for filename in a.convert_only:
            negative_to_jpeg(filename,film=a.film,gamma=a.gamma,rotate=a.rotate)
        return 0
    if a.self_test:self_test();readiness_self_test();bridge_self_test();output_self_test();strip_self_test();warm_self_test();observed_feed_self_test();single_self_test();session_self_test();restart_self_test();restart_transport_self_test();fast_read_self_test();cancel_loaded_self_test();return 0
    if a.strip_self_test:strip_self_test();return 0
    if a.scan_strip or a.scan_one or a.session:validate_base(a.base)
    if a.scan_one and a.clean:p.error('IR dust correction is not supported on the RGB-only single-frame path')
    if a.check_engine:
        upstream_modules();print('ENGINE READY: no hardware access.');return 0
    if sys.platform!='win32' or not sys.stdin.isatty():raise EngineRefusal('Use interactive Windows CMD')
    from win_backend import WinMutex
    if a.eject_600:
        marker=check_refused_log(a.eject_600)
        mod=upstream_modules()
        print('Only for a stationary, still latched holder after the refused 600 DPI eject. No intervening power cycle or movement.')
        if input('If all conditions hold, type EJECT to request one normal eject: ').strip()!='EJECT':return 0
        with WinMutex(r'Global\OpenFilm135i_USB_07B3_1436_v1'):
            dev=NativeDevice()
            try:recover_parked_600(mod,dev,marker)
            finally:dev.close()
        return 0
    if a.inspect_state:
        with WinMutex(r'Global\OpenFilm135i_USB_07B3_1436_v1'):
            dev=NativeDevice()
            try:
                seq=Sequence(dev)
                print('Restart receipt:',RESTART_RECEIPT.read_text(encoding='utf8') if RESTART_RECEIPT.is_file() else 'absent')
                for i in range(5):
                    values=[seq.get(4,0x008e,0x0122,2),seq.get(4,0x018e,0x0122,2),seq.get(4,0x018e,0x0022,2),seq.get(0x0c,0x008a,0x26fe,1)]
                    print(f'Sample {i+1}: state/status/secondary/chip =','/'.join(v.hex() for v in values),flush=True)
                    seq.sleep(.5)
                print('Read-only diagnostic complete. No receipt changes, writes or motion.')
                return 0
            finally:dev.close()
    if a.check_ready:
        with WinMutex(r'Global\OpenFilm135i_USB_07B3_1436_v1'):
            dev=NativeDevice()
            try:return 0 if check_ready(Sequence(dev)) else 3
            finally:dev.close()
    # Engine compatibility checked BEFORE opening the scanner or prompting.
    mod=upstream_modules()
    if a.scan_strip:
        strip_preflight(mod,a.scan_strip,a.output,a.film,a.dpi)
        if a.repeat>1:warm_preflight(mod)
    if a.scan_one:a.output=single_output_preflight(a.output,a.base)
    first_job=None
    if a.session:
        if a.clean:p.error("--session keeps dust correction off for mixed-film operation")
        warm_preflight(mod)
        first_job=session_choice()
        if first_job is None:return 0
        session_preflight(mod,first_job,a.output,a.base)
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s',stream=sys.stdout,force=True)
    # No environment-injected external trace/calibration cache configuration.
    for key in ('OF135I_DUMP_CAL','OF135I_TRACE','OF135I_TRACE_USB'):os.environ.pop(key,None)
    stem=ROOT/('native-v54-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f'))
    print('3600 DPI interactive mixed-film session; IR correction off.' if a.session else f'{a.dpi} DPI, dual RGB+IR, slots 1–{a.scan_strip}, one sweep.' if a.scan_strip else '3600 DPI, RGB only; '+(f'one {a.film} photograph in slot 1; no infrared.' if a.scan_one else 'full calibration, empty holder.'),flush=True)
    print('Close other scanner software. Holder OUT. Cold start or a clean v54 session restart is required. Use expendable film; cut power on abnormal movement. Never force holder.',flush=True)
    with WinMutex(r'Global\OpenFilm135i_USB_07B3_1436_v1'):
        dev=NativeDevice();seq=Sequence(dev)
        try:
            initial_warm=False
            if a.session:
                initial_warm=consume_restart_receipt(mod,seq)
            elif RESTART_RECEIPT.exists():
                RESTART_RECEIPT.unlink() # invalidate before any other hardware operation
            if not initial_warm:
                if not check_ready(seq):return 3
                seq.initialize();seq.wait_insert(holder_label=(f"HOLDER WITH {first_job[0]} EXPENDABLE {first_job[1].upper()} NEGATIVE(S) IN SLOTS 1-{first_job[0]}" if a.session else f"HOLDER WITH {a.scan_strip} EXPENDABLE {a.film.upper()} NEGATIVES IN SLOTS 1-{a.scan_strip}" if a.scan_strip else f"HOLDER WITH ONE EXPENDABLE {'BLACK-AND-WHITE' if a.film=='bw' else 'COLOR'} NEGATIVE IN SLOT 1" if a.scan_one else "EMPTY HOLDER"));seq.load()
                verify_handoff(seq)
                print('LOAD VERIFIED: beginning scan automatically.',flush=True)
            if a.session:
                completed=session_loop(mod,seq,first_job,a,initial_warm=initial_warm)
                if completed:
                    try:save_restart_receipt(mod,seq)
                    except (EngineRefusal,OSError) as e:print('Clean restart not saved:',e,'; cold start required next time.',flush=True)
            elif a.scan_strip:
                for job in range(a.repeat):
                    print(f'JOB {job+1}/{a.repeat}',flush=True)
                    if job:strip_preflight(mod,a.scan_strip,a.output,a.film,a.dpi)
                    if not run_strip(mod,seq,a.scan_strip,a.output,a.base,dpi=a.dpi,film=a.film,gamma=a.gamma,rotate=a.rotate,clean=a.clean,keep_negative=a.keep_negative,debug_files=a.debug_files,warm=bool(job)):
                        print('Session ended by operator. No additional scan.',flush=True);return 0
                print('SESSION COMPLETE: all requested strips scanned and ejected.',flush=True)
            else:
                run_engine(mod,seq,'scan' if a.scan_one else 'calibrate',stem,film=a.film,gamma=a.gamma,rotate=a.rotate,keep_negative=a.keep_negative,debug_files=a.debug_files,output=a.output,base=a.base)
            return 0
        except (Exception,KeyboardInterrupt):
            print(f'STOP at {seq.stage}. No automatic retry or recovery.',flush=True)
            raise
        finally:dev.close()

if __name__=='__main__':
    if any(flag in sys.argv for flag in ('--eject-600','--self-test','--strip-self-test','--check-engine','--convert-only','--recover-strip','--help','-h')):
        try:sys.exit(main())
        except (Exception,KeyboardInterrupt) as e:print(f'STOP: {type(e).__name__}: {e}. Any original recovery raw file is retained.',file=sys.stderr);sys.exit(1)
    from win_backend import Tee
    name='native-v54-session-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f')+'.log' if '--session' in sys.argv else 'native-v54-strip-'+datetime.now().strftime('%Y%m%d-%H%M%S-%f')+'.log' if '--scan-strip' in sys.argv else 'native-v54-scan.log' if '--scan-one' in sys.argv else 'native-v54-calibrate.log' if '--calibrate-test' in sys.argv else 'native-v54-ready.log'
    with (ROOT/name).open('w',encoding='utf8') as log:
        stdout,stderr=sys.stdout,sys.stderr;sys.stdout,sys.stderr=Tee(stdout,log),Tee(stderr,log)
        try:rc=main()
        except (Exception,KeyboardInterrupt) as e:
            print(f'STOP: {type(e).__name__}: {e}. No automatic recovery. Never force holder.',flush=True)
            traceback.print_exc(file=log);rc=1
        finally:sys.stdout,sys.stderr=stdout,stderr
    print('Log:',ROOT/name);sys.exit(rc)
