import asyncio
import logging
import os
import re
import shutil
import signal
import sys
import tempfile
import traceback
from datetime import datetime
from pathlib import Path
from typing import Optional
from zipfile import ZipFile, BadZipFile
from subprocess import check_output, CalledProcessError

from telegram import Update, Document
from telegram.constants import ChatAction
from telegram.ext import Application, CommandHandler, MessageHandler, ContextTypes, filters
from telegram.error import TelegramError, Conflict, NetworkError

# ========== LOGGING SETUP ==========
logging.basicConfig(
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    level=logging.INFO
)
logger = logging.getLogger(__name__)

# ========== CONFIG ==========
TELEGRAM_TOKEN = os.getenv("TELEGRAM_TOKEN", "8261282312:AAFyHBlCn90hqSuRv6K1TvCCd2HCyPQZnWg").strip()

ALLOWED_USERNAMES = {
    name.lstrip("@").lower()
    for name in [
        "bluetriple4",
        "ff_dex",
    ]
}

TASK_ROOT = Path(os.getenv("TASK_ROOT", tempfile.gettempdir()))
DCC_DIR = Path(__file__).parent / "BT4-Dex2c"
DCC_SCRIPT = DCC_DIR / "dcc.py"
MAX_FILE_SIZE = int(os.getenv("MAX_FILE_SIZE", 50 * 1024 * 1024))  # 50MB
PROCESSING_TIMEOUT = int(os.getenv("PROCESSING_TIMEOUT", 1800))  # 30 minutes
process_lock = asyncio.Lock()

# ===========================

def _username_allowed(update: Update) -> bool:
    """Check if user is authorized to use the bot."""
    user = update.effective_user
    if not user:
        return False
    username = (user.username or "").lower()
    return username in ALLOWED_USERNAMES

def _ensure_ready() -> None:
    """Verify all required components are available."""
    if not TELEGRAM_TOKEN:
        raise RuntimeError("TELEGRAM_TOKEN is not set.")
    
    if not DCC_DIR.exists():
        raise FileNotFoundError(f"Required directory not found: {DCC_DIR}")
    
    if not DCC_SCRIPT.exists():
        raise FileNotFoundError(f"Required script not found: {DCC_SCRIPT}")
    
    try:
        test_file = DCC_DIR / f"test_{datetime.now().timestamp()}.tmp"
        test_file.touch()
        test_file.unlink()
    except Exception as e:
        raise RuntimeError(f"DCC_DIR is not writable: {e}")
    
    # Check for aapt
    try:
        check_output(["aapt", "version"])
    except (FileNotFoundError, CalledProcessError):
        raise RuntimeError("aapt not found. Install it with 'pkg install aapt'.")
    
    TASK_ROOT.mkdir(parents=True, exist_ok=True)
    logger.info(f"Task root directory: {TASK_ROOT}")

def _safe_filename(name: str) -> str:
    """Create a safe filename by replacing invalid characters."""
    safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', '_', name)
    if len(safe_name) > 200:
        name_part, ext = os.path.splitext(safe_name)
        safe_name = name_part[:200-len(ext)] + ext
    return safe_name

def _validate_apk(apk_path: Path) -> None:
    """Validate APK file integrity and check for classes.dex."""
    try:
        with ZipFile(apk_path, 'r') as zip_file:
            zip_file.testzip()
            file_list = zip_file.namelist()
            logger.info(f"APK contents: {len(file_list)} files")
            dex_files = [name for name in file_list if name.startswith("classes") and name.endswith(".dex")]
            logger.info(f"Found DEX files: {dex_files}")
            if not dex_files:
                raise RuntimeError("APK contains no classes.dex files. dex2c requires Dalvik bytecode.")
    except BadZipFile as e:
        raise RuntimeError(f"Invalid or corrupted APK file: {e}")

def _check_disk_space(path: Path) -> None:
    """Check if there's enough disk space in the directory."""
    stat = os.statvfs(path)
    free_space = stat.f_bavail * stat.f_frsize
    min_space = 100 * 1024 * 1024  # 100MB
    if free_space < min_space:
        raise RuntimeError(f"Insufficient disk space in {path}: {free_space / (1024*1024):.1f}MB available")

def _extract_package_name_with_apkutils2(apk_path: Path) -> Optional[str]:
    """Extract package name using apkutils2 library."""
    try:
        import apkutils2
        logger.info("Using apkutils2 to extract package name")
        with open(apk_path, 'rb') as f:
            apk_data = f.read()
        apk = apkutils2.APK(apk_data)
        manifest = apk.get_manifest()
        for key in ['package', 'package_name', '@package']:
            if key in manifest:
                package = manifest[key]
                if isinstance(package, str) and package.strip():
                    logger.info(f"Found package name: {package}")
                    return package.strip()
        logger.warning("Package name not found in manifest using apkutils2")
        return None
    except ImportError:
        logger.warning("apkutils2 not available, will use aapt method")
        return None
    except Exception as e:
        logger.warning(f"apkutils2 failed to extract package name: {e}")
        return None

def _extract_package_name_with_aapt(apk_path: Path) -> Optional[str]:
    """Extract package name using aapt."""
    try:
        logger.info("Using aapt to extract package name")
        output = check_output(["aapt", "dump", "badging", str(apk_path)], text=True)
        logger.info(f"aapt output: {output[:200]}...")  # Log first 200 chars
        match = re.search(r"package: name='([a-zA-Z0-9._]+)'", output)
        if match:
            package_name = match.group(1)
            logger.info(f"Found package name using aapt: {package_name}")
            return package_name
        logger.warning("Package name not found using aapt")
        return None
    except CalledProcessError as e:
        logger.error(f"aapt failed: {e}")
        return None
    except Exception as e:
        logger.error(f"aapt extraction failed: {e}")
        return None

def _extract_package_name_from_manifest(apk_path: Path) -> Optional[str]:
    """Extract package name by reading AndroidManifest.xml from APK."""
    try:
        import xml.etree.ElementTree as ET
        from zipfile import ZipFile
        
        logger.info("Trying to extract package name from AndroidManifest.xml")
        with ZipFile(apk_path, 'r') as zip_file:
            # Try to read AndroidManifest.xml (usually binary)
            if 'AndroidManifest.xml' in zip_file.namelist():
                manifest_data = zip_file.read('AndroidManifest.xml')
                # Simple search for package name in binary data
                manifest_str = manifest_data.decode('utf-8', errors='ignore')
                # Look for package patterns
                patterns = [
                    r'package="([a-zA-Z0-9._]+)"',
                    r'package=([a-zA-Z0-9._]+)',
                    r'([a-zA-Z0-9]+\.[a-zA-Z0-9._]+\.[a-zA-Z0-9._]+)'  # General package pattern
                ]
                for pattern in patterns:
                    matches = re.findall(pattern, manifest_str)
                    for match in matches:
                        package_name = match
                        if '.' in package_name and len(package_name.split('.')) >= 2:
                            logger.info(f"Found package name from manifest: {package_name}")
                            return package_name
        return None
    except Exception as e:
        logger.warning(f"Failed to extract package name from manifest: {e}")
        return None

async def _get_package_name(apk_path: Path) -> tuple[str, bool]:
    """Extract package name from APK file, return package name and whether it's a fallback."""
    logger.info(f"Extracting package name from: {apk_path}")
    
    # Method 1: Try apkutils2 first
    package_name = _extract_package_name_with_apkutils2(apk_path)
    is_fallback = False
    
    # Method 2: Try aapt if apkutils2 failed
    if not package_name:
        package_name = _extract_package_name_with_aapt(apk_path)
    
    # Method 3: Try reading AndroidManifest.xml directly from APK
    if not package_name:
        package_name = _extract_package_name_from_manifest(apk_path)
    
    # Method 4: Use broad filter as fallback
    if not package_name:
        logger.warning("Could not extract package name, using broad filter")
        package_name = ".*"  # Match all packages
        is_fallback = True
        logger.info(f"Using broad filter pattern: {package_name}")
    
    return package_name, is_fallback

async def _try_dex2c_with_filter(
    apk_path: Path, 
    package_txt: Path, 
    pattern: str,
    output_name: str,
    log_file: Path,
    status_message,
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int,
    strategy_name: str
) -> Optional[Path]:
    """Try dex2c conversion with a specific filter."""
    
    async with process_lock:
        dcc_apk = DCC_DIR / apk_path.name
        dcc_package_txt = DCC_DIR / "package.txt"
        dcc_output = DCC_DIR / output_name
        
        try:
            # Clean up any existing output
            if dcc_output.exists():
                dcc_output.unlink()
                
            # Copy files to DCC_DIR
            shutil.copy(apk_path, dcc_apk)
            shutil.copy(package_txt, dcc_package_txt)
            logger.info(f"Copied files for {strategy_name} strategy")
            
            # Verify file permissions
            for file_path in [dcc_apk, dcc_package_txt, DCC_SCRIPT]:
                if not os.access(file_path, os.R_OK):
                    raise RuntimeError(f"Cannot read file: {file_path}")
            if not os.access(DCC_DIR, os.W_OK):
                raise RuntimeError(f"Cannot write to directory: {DCC_DIR}")
            
            # Build dcc.py command
            cmd = [
                "python3",
                str(DCC_SCRIPT.absolute()),
                "-a", str(dcc_apk.absolute()),
                "-o", str(dcc_output.absolute()),
                "--filter", str(dcc_package_txt.absolute()),
            ]
            
            logger.info(f"Running {strategy_name} strategy: {' '.join(cmd)} in cwd {DCC_DIR}")
            await status_message.edit_text(f"⚙️ Trying {strategy_name} conversion strategy...\nFilter: {pattern}")
            
            await context.bot.send_chat_action(chat_id=chat_id, action=ChatAction.TYPING)
            
            try:
                process = await asyncio.wait_for(
                    asyncio.create_subprocess_exec(
                        *cmd,
                        cwd=str(DCC_DIR),
                        stdout=asyncio.subprocess.PIPE,
                        stderr=asyncio.subprocess.PIPE,
                    ),
                    timeout=10
                )
                
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(),
                    timeout=PROCESSING_TIMEOUT
                )
                
                # Save logs to file
                with open(log_file, 'w', encoding='utf-8') as f:
                    f.write(f"Strategy: {strategy_name}\n")
                    f.write(f"Package filter: {pattern}\n")
                    f.write(f"APK: {apk_path.name}\n")
                    f.write(f"Return code: {process.returncode}\n")
                    if stdout:
                        f.write(f"STDOUT:\n{stdout.decode('utf-8', errors='ignore')}\n")
                    if stderr:
                        f.write(f"STDERR:\n{stderr.decode('utf-8', errors='ignore')}\n")
                logger.info(f"Saved {strategy_name} logs to {log_file}")
                
                # Log to console
                if stdout:
                    logger.info(f"dex2c {strategy_name} stdout: {stdout.decode('utf-8', errors='ignore')}")
                if stderr:
                    logger.warning(f"dex2c {strategy_name} stderr: {stderr.decode('utf-8', errors='ignore')}")
                
            except asyncio.TimeoutError:
                logger.error(f"dex2c {strategy_name} process timed out")
                raise RuntimeError(f"Process timed out after {PROCESSING_TIMEOUT} seconds")
            
            if process.returncode != 0:
                error_msg = f"dex2c {strategy_name} failed with exit code {process.returncode}"
                logger.warning(error_msg)
                raise RuntimeError(error_msg)
            
            if not dcc_output.exists():
                error_msg = f"Output APK file was not created with {strategy_name} strategy"
                logger.warning(error_msg)
                raise RuntimeError(error_msg)
            
            output_size = dcc_output.stat().st_size
            if output_size == 0:
                raise RuntimeError(f"Output APK file is empty with {strategy_name} strategy")
            
            logger.info(f"dex2c {strategy_name} completed successfully. Output size: {output_size} bytes")
            
            # Copy output to a safe location before cleanup
            final_output = DCC_DIR / f"bt4_{strategy_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.apk"
            shutil.copy(dcc_output, final_output)
            return final_output
            
        finally:
            # Clean up files in DCC_DIR
            for file_to_remove in [dcc_apk, dcc_package_txt, dcc_output]:
                if file_to_remove and file_to_remove.exists():
                    try:
                        file_to_remove.unlink()
                        logger.info(f"Removed {file_to_remove} from DCC_DIR")
                    except Exception as e:
                        logger.warning(f"Failed to remove {file_to_remove}: {e}")

async def _run_dex2c_process(
    apk_path: Path,
    work_dir: Path,
    status_message,
    context: ContextTypes.DEFAULT_TYPE,
    chat_id: int
) -> Path:
    """Run the dex2c conversion process with improved error handling."""
    try:
        _validate_apk(apk_path)
        _check_disk_space(DCC_DIR)
        
        await status_message.edit_text("🔍 Analyzing APK structure...")
        package_name, is_fallback = await _get_package_name(apk_path)
        logger.info(f"Using package name: {package_name} (fallback: {is_fallback})")
        
        # Create multiple filter strategies
        filters_to_try = []
        
        if not is_fallback and package_name != ".*":
            # Strategy 1: Specific package filter
            specific_filter = package_name.replace(".", "/") + "/.*;.*"
            filters_to_try.append(("specific", specific_filter))
            
            # Strategy 2: Broader package filter (just main package)
            main_package = ".".join(package_name.split(".")[:2]) if "." in package_name else package_name
            broad_filter = main_package.replace(".", "/") + "/.*;.*"
            if broad_filter != specific_filter:
                filters_to_try.append(("broad", broad_filter))
        
        # Strategy 3: Very broad filter
        filters_to_try.append(("universal", ".*;.*"))
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_name = "converted.apk"
        
        # Try each filter strategy
        for strategy_name, pattern in filters_to_try:
            logger.info(f"Trying {strategy_name} filter strategy: {pattern}")
            
            package_txt = work_dir / f"package_{strategy_name}.txt"
            package_txt.write_text(pattern, encoding="utf-8")
            log_file = DCC_DIR / f"dex2c_log_{timestamp}_{strategy_name}.txt"
            
            try:
                result = await _try_dex2c_with_filter(
                    apk_path, package_txt, pattern, output_name, log_file, 
                    status_message, context, chat_id, strategy_name
                )
                if result:
                    logger.info(f"Success with {strategy_name} filter strategy")
                    return result
            except Exception as e:
                logger.warning(f"{strategy_name} filter strategy failed: {e}")
                continue
        
        # If all strategies failed
        raise RuntimeError("All filter strategies failed. The APK may not contain convertible Dalvik bytecode or may be corrupted.")
        
    except Exception as e:
        logger.error(f"dex2c process failed: {e}")
        raise

async def start_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /start command."""
    if not _username_allowed(update):
        await update.message.reply_text("❌ Access denied.")
        return
    welcome_msg = (
        "🤖 **Dex2C Telegram Bot**\n\n"
        "✅ Bot is online and ready!\n\n"
        "📱 Send me an APK file to convert it using dex2c.\n"
        "⚠️ Maximum file size: 50MB\n"
        "⏱️ Processing may take several minutes depending on APK size.\n\n"
        "Use /help for more information."
    )
    await update.message.reply_text(welcome_msg, parse_mode='Markdown')

async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /help command."""
    if not _username_allowed(update):
        await update.message.reply_text("❌ Access denied.")
        return
    help_msg = (
        "🔧 **Dex2C Bot Help**\n\n"
        "**How to use:**\n"
        "1️⃣ Send an APK file to the bot\n"
        "2️⃣ Wait for processing to complete\n"
        "3️⃣ Download the converted APK\n\n"
        "**Limitations:**\n"
        "• Maximum file size: 50MB\n"
        "• Processing timeout: 30 minutes\n"
        "• Only APK files are accepted\n\n"
        "**Commands:**\n"
        "/start - Start the bot\n"
        "/help - Show this help message\n"
        "/status - Check bot status"
    )
    await update.message.reply_text(help_msg, parse_mode='Markdown')

async def status_command(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /status command."""
    if not _username_allowed(update):
        await update.message.reply_text("❌ Access denied.")
        return
    try:
        dcc_status = "✅ Available" if DCC_SCRIPT.exists() else "❌ Missing"
        task_dir_status = "✅ Available" if TASK_ROOT.exists() else "❌ Missing"
        dcc_dir_writable = "✅ Writable" if os.access(DCC_DIR, os.W_OK) else "❌ Not writable"
        
        try:
            check_output(["aapt", "version"])
            aapt_status = "✅ Available"
        except:
            aapt_status = "❌ Missing"
        
        status_msg = (
            "📊 **Bot Status**\n\n"
            f"🤖 Bot: ✅ Running\n"
            f"📜 dcc.py: {dcc_status}\n"
            f"📁 Task Directory: {task_dir_status}\n"
            f"📁 BT4-Dex2c Directory: {dcc_dir_writable}\n"
            f"🛠 aapt: {aapt_status}\n"
            f"💾 Max File Size: {MAX_FILE_SIZE // (1024*1024)}MB\n"
            f"⏱️ Timeout: {PROCESSING_TIMEOUT // 60} minutes"
        )
        await update.message.reply_text(status_msg, parse_mode='Markdown')
    except Exception as e:
        await update.message.reply_text(f"❌ Error checking status: {e}")

async def handle_apk_file(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle APK file uploads."""
    if not _username_allowed(update):
        await update.message.reply_text("❌ Access denied.")
        return
    
    doc: Document = update.message.document
    if not doc or not doc.file_name:
        await update.message.reply_text("❌ Invalid file received.")
        return
    
    if not doc.file_name.lower().endswith('.apk'):
        await update.message.reply_text("❌ Please send a valid APK file (.apk extension).")
        return
    
    if doc.file_size and doc.file_size > MAX_FILE_SIZE:
        size_mb = doc.file_size / (1024 * 1024)
        max_mb = MAX_FILE_SIZE / (1024 * 1024)
        await update.message.reply_text(
            f"❌ File too large: {size_mb:.1f}MB\nMaximum allowed size: {max_mb}MB"
        )
        return
    
    work_dir = Path(tempfile.mkdtemp(prefix="dex2c_", dir=str(TASK_ROOT)))
    logger.info(f"Created work directory: {work_dir}")
    
    status_msg = await update.message.reply_text("📥 Starting APK processing...")
    safe_name = _safe_filename(doc.file_name)
    apk_local_path = work_dir / safe_name
    output_apk_path: Optional[Path] = None
    
    try:
        await status_msg.edit_text("📥 Downloading APK file...")
        await context.bot.send_chat_action(chat_id=update.effective_chat.id, action=ChatAction.TYPING)
        
        telegram_file = await context.bot.get_file(doc.file_id)
        await telegram_file.download_to_drive(custom_path=str(apk_local_path))
        
        if not apk_local_path.exists() or apk_local_path.stat().st_size == 0:
            raise RuntimeError("Failed to download APK file")
        
        downloaded_size = apk_local_path.stat().st_size
        logger.info(f"Downloaded APK: {safe_name} ({downloaded_size} bytes)")
        await status_msg.edit_text("✅ APK downloaded successfully!")
        
        output_apk_path = await _run_dex2c_process(
            apk_local_path, 
            work_dir, 
            status_msg,
            context,
            update.effective_chat.id
        )
        
        await status_msg.edit_text("📤 Sending protected APK...")
        await context.bot.send_chat_action(chat_id=update.effective_chat.id, action=ChatAction.UPLOAD_DOCUMENT)
        
        with open(output_apk_path, 'rb') as f:
            await update.message.reply_document(
                document=f,
                filename=f"dex2c_{output_apk_path.stem}.apk",
                caption="🎉 Your APK has been successfully protected with dex2c!"
            )
        
        await status_msg.edit_text("✅ Process completed successfully!")
        logger.info(f"Successfully processed APK: {safe_name}")
        
    except Exception as e:
        error_msg = f"❌ Processing failed: {str(e)}"
        logger.error(f"APK processing error: {e}")
        logger.error(traceback.format_exc())
        try:
            await status_msg.edit_text(error_msg)
        except TelegramError:
            await update.message.reply_text(error_msg)
    
    finally:
        try:
            # Clean up output file if it exists
            if output_apk_path and output_apk_path.exists():
                output_apk_path.unlink()
                logger.info(f"Cleaned up output file: {output_apk_path}")
        except Exception as cleanup_error:
            logger.warning(f"Failed to cleanup output file: {cleanup_error}")
        
        try:
            if work_dir.exists():
                shutil.rmtree(work_dir, ignore_errors=True)
                logger.info(f"Cleaned up work directory: {work_dir}")
        except Exception as cleanup_error:
            logger.warning(f"Failed to cleanup work directory: {cleanup_error}")

async def handle_non_apk_documents(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle non-APK document uploads."""
    if not _username_allowed(update):
        return
    doc = update.message.document
    filename = doc.file_name if doc else "unknown"
    await update.message.reply_text(f"❌ Invalid file type: {filename}\nPlease send only APK files (.apk extension).")

async def error_handler(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Global error handler for the bot."""
    logger.error("Exception while handling an update:", exc_info=context.error)
    if isinstance(context.error, Conflict):
        logger.error("Bot conflict detected - another instance may be running")
        return
    if isinstance(context.error, NetworkError):
        logger.warning("Network error occurred, continuing...")
        return
    if update and hasattr(update, 'effective_chat') and update.effective_chat:
        try:
            await context.bot.send_message(
                chat_id=update.effective_chat.id,
                text="❌ An unexpected error occurred. Please try again later."
            )
        except Exception:
            pass

async def shutdown_handler(application: Application) -> None:
    """Gracefully shutdown the bot."""
    logger.info("Shutting down bot...")
    try:
        await application.stop()
        await application.shutdown()
        logger.info("Bot shutdown complete")
    except Exception as e:
        logger.error(f"Error during shutdown: {e}")

def signal_handler(signum, frame):
    """Handle shutdown signals."""
    logger.info(f"Received signal {signum}, initiating shutdown...")
    sys.exit(0)

async def cleanup_bot_webhook(token: str) -> None:
    """Clean up any existing webhooks and pending updates."""
    try:
        from telegram import Bot
        bot = Bot(token)
        await bot.delete_webhook(drop_pending_updates=True)
        logger.info("Cleared existing webhook and pending updates")
        await bot.close()
    except Exception as e:
        logger.warning(f"Could not clear webhook: {e}")

def main() -> None:
    """Main function to run the bot."""
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    async def run_bot():
        application = None
        try:
            _ensure_ready()
            logger.info("Bot setup verification passed")
            
            logger.info("Cleaning up existing bot state...")
            await cleanup_bot_webhook(TELEGRAM_TOKEN)
            await asyncio.sleep(2)
            
            application = (
                Application.builder()
                .token(TELEGRAM_TOKEN)
                .connect_timeout(30)
                .read_timeout(30)
                .write_timeout(30)
                .pool_timeout(30)
                .build()
            )
            
            application.add_error_handler(error_handler)
            application.add_handler(CommandHandler("start", start_command))
            application.add_handler(CommandHandler("help", help_command))
            application.add_handler(CommandHandler("status", status_command))
            
            apk_filter = filters.Document.FileExtension("apk")
            application.add_handler(MessageHandler(filters.Document.ALL & apk_filter, handle_apk_file))
            
            non_apk_filter = filters.Document.ALL & ~apk_filter
            application.add_handler(MessageHandler(non_apk_filter, handle_non_apk_documents))
            
            logger.info("🤖 Telegram Dex2C Bot is starting...")
            logger.info(f"Authorized users: {list(ALLOWED_USERNAMES)}")
            logger.info(f"Max file size: {MAX_FILE_SIZE / (1024*1024):.1f}MB")
            logger.info(f"Processing timeout: {PROCESSING_TIMEOUT}s")
            
            await application.initialize()
            await application.start()
            
            updater = application.updater
            await updater.start_polling(
                drop_pending_updates=True,
                allowed_updates=['message', 'edited_message'],
                error_callback=lambda exc: logger.error(f"Polling error: {exc}")
            )
            
            logger.info("✅ Bot is now running and polling for updates")
            
            while True:
                await asyncio.sleep(1)
                
        except KeyboardInterrupt:
            logger.info("Bot stopped by user (Ctrl+C)")
        except Exception as e:
            logger.error(f"Fatal error in bot: {e}")
            logger.error(traceback.format_exc())
        finally:
            if application:
                try:
                    await shutdown_handler(application)
                except Exception as cleanup_error:
                    logger.error(f"Error during cleanup: {cleanup_error}")
    
    try:
        asyncio.run(run_bot())
    except KeyboardInterrupt:
        logger.info("Bot terminated by user")
    except Exception as e:
        logger.error(f"Failed to start bot: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()