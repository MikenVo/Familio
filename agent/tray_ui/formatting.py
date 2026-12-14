def duration(seconds):
    hours, minutes = divmod(seconds // 60, 60)
    if hours and not minutes:
        return f"{hours} giờ"
    return (f"{hours} giờ " if hours else "") + f"{minutes} phút"
