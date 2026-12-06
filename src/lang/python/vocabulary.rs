//! Offline vocabulary snapshot from CPython 3.11 (across platforms), plus common packages.
use once_cell::sync::Lazy;
use std::collections::HashSet;
const MODULES: &str =
    "PIL __future__ _abc _aix_support _ast _asyncio _bisect _blake2 _bootsubprocess _bz2 _codecs
_codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp _codecs_kr _codecs_tw _collections _collections_abc
_compat_pickle _compression _contextvars _crypt _csv _ctypes _curses _curses_panel _datetime _dbm
_decimal _elementtree _frozen_importlib _frozen_importlib_external _functools _gdbm _hashlib _heapq
_imp _io _json _locale _lsprof _lzma _markupbase _md5 _msi _multibytecodec _multiprocessing _opcode
_operator _osx_support _overlapped _pickle _posixshmem _posixsubprocess _py_abc _pydecimal _pyio
_queue _random _scproxy _sha1 _sha256 _sha3 _sha512 _signal _sitebuiltins _socket _sqlite3 _sre _ssl
_stat _statistics _string _strptime _struct _symtable _thread _threading_local _tkinter _tokenize
_tracemalloc _typing _uuid _warnings _weakref _weakrefset _winapi _zoneinfo abc aifc aiohttp alembic
antigravity argparse array ast asynchat asyncio asyncore atexit attr attrs audioop base64 bdb
binascii bisect boto3 botocore builtins bz2 cProfile calendar celery cgi cgitb chunk click cmath cmd
code codecs codeop collections colorsys compileall concurrent configparser contextlib contextvars
copy copyreg crypt cryptography csv ctypes curses dataclasses datetime dbm decimal difflib dis
distutils django doctest email encodings ensurepip enum errno fastapi faulthandler fcntl filecmp
fileinput flask fnmatch fractions ftplib functools gc genericpath getopt getpass gettext glob
graphlib grp gzip hashlib heapq hmac html http httpx idlelib imaplib imghdr imp importlib inspect io
ipaddress itertools jinja2 json keyword lib2to3 linecache locale logging lzma mailbox mailcap
marshal math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath
nturl2path numbers numpy opcode operator optparse os ossaudiodev packaging pandas pathlib pdb pickle
pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty pwd
py_compile pyclbr pydantic pydantic_core pydoc pydoc_data pyexpat pytest pyyaml queue quopri random
re readline redis reprlib requests resource rlcompleter runpy sched scipy secrets select selectors
setuptools shelve shlex shutil signal site sklearn smtpd smtplib sndhdr socket socketserver spwd
sqlalchemy sqlite3 sre_compile sre_constants sre_parse ssl starlette stat statistics string
stringprep struct subprocess sunau symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile
termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback
tracemalloc tty turtle turtledemo typer types typing unicodedata unittest urllib uu uuid uvicorn
venv warnings wave weakref webbrowser werkzeug winreg winsound wsgiref xdrlib xml xmlrpc yaml zipapp
zipfile zipimport zlib zoneinfo";
const BUILTINS: &str =
    "ArithmeticError AssertionError AttributeError BaseException BaseExceptionGroup BlockingIOError
BrokenPipeError BufferError BytesWarning ChildProcessError ConnectionAbortedError ConnectionError
ConnectionRefusedError ConnectionResetError DeprecationWarning EOFError Ellipsis EncodingWarning
EnvironmentError Exception ExceptionGroup False FileExistsError FileNotFoundError FloatingPointError
FutureWarning GeneratorExit IOError ImportError ImportWarning IndentationError IndexError
InterruptedError IsADirectoryError KeyError KeyboardInterrupt LookupError MemoryError
ModuleNotFoundError NameError None NotADirectoryError NotImplemented NotImplementedError OSError
OverflowError PendingDeprecationWarning PermissionError ProcessLookupError RecursionError
ReferenceError ResourceWarning RuntimeError RuntimeWarning StopAsyncIteration StopIteration
SyntaxError SyntaxWarning SystemError SystemExit TabError TimeoutError True TypeError
UnboundLocalError UnicodeDecodeError UnicodeEncodeError UnicodeError UnicodeTranslateError
UnicodeWarning UserWarning ValueError Warning WindowsError ZeroDivisionError __build_class__
__debug__ __doc__ __import__ __loader__ __name__ __package__ __spec__ abs aiter all and anext any as
ascii assert async asyncSetUp asyncTearDown await bin bool break breakpoint bytearray bytes callable
case chr class classmethod cls compile complex continue copyright credits def del delattr deleter
dict dir divmod elif else enumerate eval except exec exit filter finally float for format from
from_orm frozenset getattr getter global globals hasattr hash help hex id if import in input int is
isinstance issubclass iter json lambda len license list load_tests locals map match max memoryview
min model_config model_copy model_dump model_dump_json model_fields model_json_schema
model_post_init model_rebuild model_validate model_validate_json next nonlocal not object oct open
or ord parse_obj parse_raw pass pow print property quit raise range repr return reversed round
schema schema_json self set setUp setUpClass setUpModule setUpTestData setattr setter slice sorted
staticmethod str sum super tearDown tearDownClass tearDownModule try tuple type vars while with
yield zip";

static MOD: Lazy<HashSet<&str>> = Lazy::new(|| MODULES.split_whitespace().collect());
static NAMES: Lazy<HashSet<&str>> = Lazy::new(|| BUILTINS.split_whitespace().collect());
pub(super) fn module(s: &str) -> bool {
    MOD.contains(s)
}
pub(crate) fn reserved(s: &str) -> bool {
    s == "_"
        || (s.starts_with("__") && s.ends_with("__"))
        || s.starts_with("test_")
        || NAMES.contains(s)
}
